//! Versioned identity mapping for controller capability dispatches.
//!
//! This is a durable dispatch and lifecycle-evidence model, not a transport,
//! authorization policy, or workload-effect implementation.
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
const DISPATCH_STORE_VERSION: u32 = 7;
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
    Mesh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SdkLeaseUse {
    Exclusive,
    Shared,
}

/// A qualified identity scope or a mesh-wide shared-lease domain. The JSON
/// representation is the qualified `{mesh,id}` object for identity scopes
/// and a mesh ID string for mesh scope, matching service-dispatch/1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SdkLeaseScope {
    Qualified(QualifiedRef),
    Mesh(String),
}

impl SdkLeaseScope {
    pub fn validate(&self) -> Result<(), DispatchRecordError> {
        match self {
            Self::Qualified(scope) => scope.validate(),
            Self::Mesh(mesh) => validate_component(mesh, "SDK lease mesh scope"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SdkServiceDispatchLease {
    /// Resource identifier from the SDK service-dispatch template.
    pub resource_id: String,
    pub lease_id: String,
    pub use_kind: SdkLeaseUse,
    /// SDK service-dispatch epoch; independent of the Ozma resource fence.
    /// Shared leases may omit the epoch where the contract does not define one.
    #[serde(deserialize_with = "deserialize_required_epoch")]
    pub epoch: Option<u64>,
    pub scope_kind: SdkLeaseScopeKind,
    pub scope: SdkLeaseScope,
}

fn deserialize_required_epoch<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<u64>::deserialize(deserializer)
}

impl SdkServiceDispatchLease {
    pub(crate) fn validate(&self) -> Result<(), DispatchRecordError> {
        validate_component(&self.resource_id, "SDK lease resource id")?;
        validate_component(&self.lease_id, "SDK lease id")?;
        if !matches!(
            (self.use_kind, self.epoch),
            (SdkLeaseUse::Exclusive, Some(epoch)) if epoch > 0
        ) && !matches!((self.use_kind, self.epoch), (SdkLeaseUse::Shared, None))
        {
            return Err(DispatchRecordError::Invalid("SDK lease epoch"));
        }
        self.scope.validate()
    }
}

/// Durable mapping keys belonging to distinct authority and lifecycle domains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityDispatchRecord {
    pub schema_version: u32,
    pub controller_id: String,
    pub dispatch_id: String,
    pub manifest_digest: String,
    pub template_id: String,
    pub principal: QualifiedRef,
    pub instance: QualifiedRef,
    pub session: QualifiedRef,
    /// Identity/scope evidence for each SDK service-dispatch resource lease.
    /// Kind-specific A4 grants are resolved and delivered by a separate
    /// provider path; this list does not itself confer resource access.
    pub sdk_leases: Vec<SdkServiceDispatchLease>,
    pub ozma_workload_id: String,
    pub ozma_resource_lease_id: String,
    /// Fencing epoch from the exact Ozma ResourceLease, kept separate from
    /// the SDK lease identity and resource lease ID.
    pub ozma_resource_fencing_epoch: u64,
}

impl CapabilityDispatchRecord {
    pub fn validate(&self) -> Result<(), DispatchRecordError> {
        if self.schema_version != 6 {
            return Err(DispatchRecordError::UnsupportedVersion);
        }
        validate_component(&self.dispatch_id, "dispatch id")?;
        validate_component(&self.controller_id, "controller id")?;
        validate_digest(&self.manifest_digest)?;
        validate_component(&self.template_id, "template id")?;
        self.principal.validate()?;
        self.instance.validate()?;
        self.session.validate()?;
        if self.sdk_leases.is_empty() || self.sdk_leases.len() > 256 {
            return Err(DispatchRecordError::Invalid("SDK lease bindings"));
        }
        let mut resources = BTreeSet::new();
        for lease in &self.sdk_leases {
            lease.validate()?;
            if !resources.insert(&lease.resource_id) {
                return Err(DispatchRecordError::Invalid("duplicate SDK lease resource"));
            }
            let matches_scope = match (lease.scope_kind, &lease.scope) {
                (SdkLeaseScopeKind::Principal, SdkLeaseScope::Qualified(scope)) => {
                    scope == &self.principal
                }
                (SdkLeaseScopeKind::Session, SdkLeaseScope::Qualified(scope)) => {
                    scope == &self.session
                }
                (SdkLeaseScopeKind::Instance, SdkLeaseScope::Qualified(scope)) => {
                    scope == &self.instance
                }
                // The durable dispatch record does not carry the trusted
                // shareWithin membership decision. Admission must establish
                // that relationship; this record validates only mesh shape.
                (SdkLeaseScopeKind::Mesh, SdkLeaseScope::Mesh(_)) => true,
                _ => false,
            };
            if !matches_scope {
                return Err(DispatchRecordError::Invalid("SDK lease scope binding"));
            }
        }
        WorkloadId::parse(self.ozma_workload_id.clone())
            .map_err(|_| DispatchRecordError::Invalid("Ozma workload id"))?;
        validate_component(&self.ozma_resource_lease_id, "Ozma resource lease id")?;
        if self.ozma_resource_fencing_epoch == 0 {
            return Err(DispatchRecordError::Invalid("Ozma resource fencing epoch"));
        }
        Ok(())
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
    DispatchNotFound,
    InvalidTransition,
    InvalidEvidence,
    FenceEpochMismatch,
    EffectsNotDrained,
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
            Self::DispatchNotFound => f.write_str("capability dispatch was not found"),
            Self::InvalidTransition => {
                f.write_str("invalid capability dispatch lifecycle transition")
            }
            Self::InvalidEvidence => {
                f.write_str("capability dispatch evidence does not match identity")
            }
            Self::FenceEpochMismatch => {
                f.write_str("capability dispatch fence epoch did not match")
            }
            Self::EffectsNotDrained => f.write_str("capability dispatch effects are not drained"),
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
    session_mesh: String,
    session_id: String,
    request_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DispatchReceipt {
    key: DispatchRequestKey,
    request_digest: String,
    request: DispatchRequestBody,
    dispatch_id: String,
    revision: u64,
    lifecycle_revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum DispatchRequestBody {
    Prepare {
        record: Box<CapabilityDispatchRecord>,
    },
    StartIntent {
        dispatch_id: String,
        generation: u64,
        resource_lease_id: String,
        resource_fencing_epoch: u64,
    },
    LaunchIssued {
        dispatch_id: String,
        generation: u64,
        resource_lease_id: String,
        resource_fencing_epoch: u64,
    },
    ProcessObserved {
        dispatch_id: String,
        desired_revision: u64,
        generation: u64,
    },
    Readiness {
        evidence: ReadinessEvidence,
    },
    Uncertain {
        dispatch_id: String,
    },
    StopIntent {
        dispatch_id: String,
    },
    RevocationIntent {
        dispatch_id: String,
    },
    FenceIntent {
        dispatch_id: String,
        required_epoch: u64,
    },
    FenceAcknowledged {
        dispatch_id: String,
        accepted_epoch: u64,
        effects_drained: bool,
    },
    Stopped {
        dispatch_id: String,
    },
    Revoked {
        dispatch_id: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadinessOutcome {
    Ready,
    Failed,
}

/// A provider readiness assertion, explicitly bound to the exact dispatch and
/// generation. The store records it; the caller must authenticate the source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadinessEvidence {
    pub dispatch_id: String,
    pub workload_id: String,
    pub desired_revision: u64,
    pub generation: u64,
    pub sdk_leases: Vec<SdkServiceDispatchLease>,
    pub ozma_resource_lease_id: String,
    pub ozma_resource_fencing_epoch: u64,
    pub outcome: ReadinessOutcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FencePurpose {
    UncertainStart,
    Stop,
    Revocation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
pub enum DispatchPhase {
    Prepared,
    LaunchIssued {
        generation: u64,
        resource_lease_id: String,
        resource_fencing_epoch: u64,
    },
    StartIntent {
        generation: u64,
        resource_lease_id: String,
        resource_fencing_epoch: u64,
    },
    ProcessObserved {
        resource_fencing_epoch: u64,
        desired_revision: u64,
        generation: u64,
    },
    Uncertain {
        resource_fencing_epoch: u64,
    },
    StopIntent {
        resource_fencing_epoch: u64,
    },
    RevocationIntent {
        resource_fencing_epoch: u64,
    },
    FenceIntent {
        previous_epoch: u64,
        required_epoch: u64,
        purpose: FencePurpose,
    },
    Fenced {
        previous_epoch: u64,
        accepted_epoch: u64,
        purpose: FencePurpose,
    },
    Stopped {
        accepted_epoch: u64,
    },
    Revoked {
        accepted_epoch: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispatchLifecycle {
    pub revision: u64,
    pub phase: DispatchPhase,
    /// Readiness is separate from process observation. `None` means unknown.
    pub readiness: Option<ReadinessEvidence>,
}

impl Default for DispatchLifecycle {
    fn default() -> Self {
        Self {
            revision: 0,
            phase: DispatchPhase::Prepared,
            readiness: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedDispatchSnapshot {
    format_version: u32,
    revision: u64,
    records: Vec<CapabilityDispatchRecord>,
    lifecycles: Vec<StoredDispatchLifecycle>,
    receipts: Vec<DispatchReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredDispatchLifecycle {
    dispatch_id: String,
    lifecycle: DispatchLifecycle,
}

type DispatchRecords = BTreeMap<String, CapabilityDispatchRecord>;
type DispatchReceipts = BTreeMap<DispatchRequestKey, DispatchReceipt>;
type DispatchLifecycles = BTreeMap<String, DispatchLifecycle>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DispatchPrepareReply {
    pub revision: u64,
    pub replayed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DispatchMutationReply {
    pub revision: u64,
    pub lifecycle_revision: u64,
    pub replayed: bool,
}

/// Stable snapshot item for startup reconciliation. Entries are returned in
/// dispatch ID order and remain bounded by the store's record limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchRecoveryEntry {
    pub record: CapabilityDispatchRecord,
    pub lifecycle: DispatchLifecycle,
    pub recovery_required: bool,
}

/// Single-writer, process-crash durable store for the controller-to-Ozmad
/// identity mappings and lifecycle intents/evidence. It does not perform
/// launch, readiness probing, readmission, authorization, or lease effects.
pub struct CapabilityDispatchStore {
    path: PathBuf,
    revision: u64,
    records: DispatchRecords,
    lifecycles: DispatchLifecycles,
    receipts: DispatchReceipts,
    recovery_required: BTreeSet<String>,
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

        let (revision, records, lifecycles, receipts) = match open_dispatch_store_file(&path) {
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
                let (records, lifecycles, receipts) = validate_dispatch_snapshot(&persisted)?;
                (persisted.revision, records, lifecycles, receipts)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                (0, BTreeMap::new(), BTreeMap::new(), BTreeMap::new())
            }
            Err(error) => return Err(error.into()),
        };
        let recovery_required = lifecycles
            .iter()
            .filter(|(_, lifecycle)| lifecycle_requires_recovery(&lifecycle.phase))
            .map(|(id, _)| id.clone())
            .collect();

        Ok(Self {
            path,
            revision,
            records,
            lifecycles,
            receipts,
            recovery_required,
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

    pub fn lifecycle(&self, dispatch_id: &str) -> Option<&DispatchLifecycle> {
        self.lifecycles.get(dispatch_id)
    }

    /// True after reopening with active or unfinished work. Callers must inspect
    /// or re-adopt that exact owner, or fence it; they may not trust stale
    /// process/readiness observations or retry start from persisted state alone.
    pub fn recovery_required(&self, dispatch_id: &str) -> bool {
        self.recovery_required.contains(dispatch_id)
    }

    /// Enumerate every persisted dispatch in deterministic order so startup
    /// reconciliation does not depend on an external caller retaining IDs.
    /// Lifecycle state is returned with the recovery bit; it is evidence for
    /// reconciliation, never authorization to adopt or restart a workload.
    pub fn recovery_entries(&self) -> Vec<DispatchRecoveryEntry> {
        self.records
            .iter()
            .filter_map(|(dispatch_id, record)| {
                self.lifecycles
                    .get(dispatch_id)
                    .map(|lifecycle| DispatchRecoveryEntry {
                        record: record.clone(),
                        lifecycle: lifecycle.clone(),
                        recovery_required: self.recovery_required.contains(dispatch_id),
                    })
            })
            .collect()
    }

    /// Check the exact caller stop request ID that committed the dispatch
    /// stop intent. The workload journal separately binds that ID to the
    /// workload and expected revision in its typed receipt.
    pub fn stop_intent_matches_request(&self, dispatch_id: &str, request_id: &str) -> bool {
        let dispatch_request_id = format!("{request_id}.dispatch-stop");
        self.receipts.values().any(|receipt| {
            receipt.dispatch_id == dispatch_id
                && receipt.key.request_id == dispatch_request_id
                && matches!(
                    &receipt.request,
                    DispatchRequestBody::StopIntent { dispatch_id: body_dispatch_id }
                        if body_dispatch_id == dispatch_id
                )
        })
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
        let key = dispatch_request_key(request_id, &record);
        let request = DispatchRequestBody::Prepare {
            record: Box::new(record.clone()),
        };
        let request_digest = dispatch_mutation_digest(request_id, &request)?;
        if let Some(receipt) = self.receipts.get(&key) {
            if receipt.request_digest != request_digest || receipt.request != request {
                return Err(DispatchStoreError::RequestIdReuse);
            }
            if let PersistOutcome::RenamedBeforeDirectorySync(error) = self.persist(
                self.revision,
                &self.records,
                &self.lifecycles,
                &self.receipts,
            )? {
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
            request,
            dispatch_id: record.dispatch_id.clone(),
            revision,
            lifecycle_revision: 0,
        };
        let mut records = self.records.clone();
        let mut lifecycles = self.lifecycles.clone();
        let mut receipts = self.receipts.clone();
        let dispatch_id = record.dispatch_id.clone();
        records.insert(dispatch_id.clone(), record);
        lifecycles.insert(dispatch_id, DispatchLifecycle::default());
        receipts.insert(key, receipt);
        let persist_outcome = self.persist(revision, &records, &lifecycles, &receipts)?;
        self.revision = revision;
        self.records = records;
        self.lifecycles = lifecycles;
        self.receipts = receipts;
        if let PersistOutcome::RenamedBeforeDirectorySync(error) = persist_outcome {
            return Err(DispatchStoreError::DurabilityUncertain(error));
        }
        Ok(DispatchPrepareReply {
            revision,
            replayed: false,
        })
    }

    /// Persist launch identity before minting its volatile one-use handle.
    pub fn record_launch_issued(
        &mut self,
        request_id: &str,
        dispatch_id: &str,
        generation: u64,
    ) -> Result<DispatchMutationReply, DispatchStoreError> {
        let record = self
            .records
            .get(dispatch_id)
            .ok_or(DispatchStoreError::DispatchNotFound)?;
        if generation == 0 {
            return Err(DispatchStoreError::InvalidEvidence);
        }
        let resource_lease_id = record.ozma_resource_lease_id.clone();
        let resource_fencing_epoch = record.ozma_resource_fencing_epoch;
        let body = DispatchRequestBody::LaunchIssued {
            dispatch_id: dispatch_id.to_owned(),
            generation,
            resource_lease_id: resource_lease_id.clone(),
            resource_fencing_epoch,
        };
        self.mutate(request_id, dispatch_id, body, move |lifecycle, record| {
            if lifecycle.phase != DispatchPhase::Prepared
                || record.ozma_resource_lease_id != resource_lease_id
                || record.ozma_resource_fencing_epoch != resource_fencing_epoch
            {
                return Err(DispatchStoreError::InvalidTransition);
            }
            lifecycle.phase = DispatchPhase::LaunchIssued {
                generation,
                resource_lease_id,
                resource_fencing_epoch,
            };
            Ok(())
        })
    }

    /// Persist start intent before invoking any workload backend. It consumes
    /// the exact launch-issued generation and resource lease.
    pub fn record_start_intent(
        &mut self,
        request_id: &str,
        dispatch_id: &str,
        generation: u64,
        resource_lease_id: &str,
        resource_fencing_epoch: u64,
    ) -> Result<DispatchMutationReply, DispatchStoreError> {
        if resource_fencing_epoch == 0 {
            return Err(DispatchStoreError::InvalidEvidence);
        }
        if self.recovery_required.contains(dispatch_id) {
            return Err(DispatchStoreError::InvalidTransition);
        }
        let body = DispatchRequestBody::StartIntent {
            dispatch_id: dispatch_id.to_owned(),
            generation,
            resource_lease_id: resource_lease_id.to_owned(),
            resource_fencing_epoch,
        };
        self.mutate(request_id, dispatch_id, body, |lifecycle, record| {
            if record.ozma_resource_lease_id != resource_lease_id
                || record.ozma_resource_fencing_epoch != resource_fencing_epoch
            {
                return Err(DispatchStoreError::FenceEpochMismatch);
            }
            if lifecycle.phase
                != (DispatchPhase::LaunchIssued {
                    generation,
                    resource_lease_id: resource_lease_id.to_owned(),
                    resource_fencing_epoch,
                })
            {
                return Err(DispatchStoreError::InvalidTransition);
            }
            lifecycle.phase = DispatchPhase::StartIntent {
                generation,
                resource_lease_id: resource_lease_id.to_owned(),
                resource_fencing_epoch,
            };
            Ok(())
        })
    }

    /// Record backend process observation. This is deliberately not readiness.
    pub fn record_process_observed(
        &mut self,
        request_id: &str,
        dispatch_id: &str,
        desired_revision: u64,
        generation: u64,
    ) -> Result<DispatchMutationReply, DispatchStoreError> {
        let body = DispatchRequestBody::ProcessObserved {
            dispatch_id: dispatch_id.to_owned(),
            desired_revision,
            generation,
        };
        self.mutate(request_id, dispatch_id, body, |lifecycle, _record| {
            if desired_revision == 0 || generation == 0 {
                return Err(DispatchStoreError::InvalidEvidence);
            }
            let resource_fencing_epoch = match lifecycle.phase {
                DispatchPhase::StartIntent {
                    resource_fencing_epoch,
                    generation: expected_generation,
                    ..
                } if expected_generation == generation => resource_fencing_epoch,
                _ => return Err(DispatchStoreError::InvalidTransition),
            };
            lifecycle.phase = DispatchPhase::ProcessObserved {
                resource_fencing_epoch,
                desired_revision,
                generation,
            };
            Ok(())
        })
    }

    /// Store a separately authenticated application readiness assertion after
    /// checking it names this exact dispatch, workload, revision, generation,
    /// and SDK lease. Process observation alone never populates readiness.
    pub fn record_readiness(
        &mut self,
        request_id: &str,
        evidence: ReadinessEvidence,
    ) -> Result<DispatchMutationReply, DispatchStoreError> {
        let dispatch_id = evidence.dispatch_id.clone();
        let body = DispatchRequestBody::Readiness {
            evidence: evidence.clone(),
        };
        self.mutate(request_id, &dispatch_id, body, |lifecycle, record| {
            let (desired_revision, generation) = match lifecycle.phase {
                DispatchPhase::ProcessObserved {
                    desired_revision,
                    generation,
                    ..
                } => (desired_revision, generation),
                _ => return Err(DispatchStoreError::InvalidTransition),
            };
            if !readiness_matches(record, &evidence, desired_revision, generation) {
                return Err(DispatchStoreError::InvalidEvidence);
            }
            lifecycle.readiness = Some(evidence);
            Ok(())
        })
    }

    /// Resolve an interrupted or otherwise ambiguous start to a state that
    /// cannot be restarted until it is fenced or exact process evidence arrives.
    pub fn record_uncertain(
        &mut self,
        request_id: &str,
        dispatch_id: &str,
    ) -> Result<DispatchMutationReply, DispatchStoreError> {
        let body = DispatchRequestBody::Uncertain {
            dispatch_id: dispatch_id.to_owned(),
        };
        self.mutate(request_id, dispatch_id, body, |lifecycle, _record| {
            let resource_fencing_epoch = match lifecycle.phase {
                DispatchPhase::StartIntent {
                    resource_fencing_epoch,
                    ..
                }
                | DispatchPhase::ProcessObserved {
                    resource_fencing_epoch,
                    ..
                } => resource_fencing_epoch,
                _ => return Err(DispatchStoreError::InvalidTransition),
            };
            lifecycle.phase = DispatchPhase::Uncertain {
                resource_fencing_epoch,
            };
            lifecycle.readiness = None;
            Ok(())
        })
    }

    /// Persist stop intent before cleanup begins.
    pub fn record_stop_intent(
        &mut self,
        request_id: &str,
        dispatch_id: &str,
    ) -> Result<DispatchMutationReply, DispatchStoreError> {
        let body = DispatchRequestBody::StopIntent {
            dispatch_id: dispatch_id.to_owned(),
        };
        self.mutate(request_id, dispatch_id, body, |lifecycle, _record| {
            let resource_fencing_epoch = match lifecycle.phase {
                DispatchPhase::StartIntent {
                    resource_fencing_epoch,
                    ..
                }
                | DispatchPhase::ProcessObserved {
                    resource_fencing_epoch,
                    ..
                }
                | DispatchPhase::Uncertain {
                    resource_fencing_epoch,
                } => resource_fencing_epoch,
                _ => return Err(DispatchStoreError::InvalidTransition),
            };
            lifecycle.phase = DispatchPhase::StopIntent {
                resource_fencing_epoch,
            };
            lifecycle.readiness = None;
            Ok(())
        })
    }

    /// Persist trusted-revocation intent before cleanup begins. This method
    /// records the decision only; its caller must supply trusted authority.
    pub fn record_revocation_intent(
        &mut self,
        request_id: &str,
        dispatch_id: &str,
    ) -> Result<DispatchMutationReply, DispatchStoreError> {
        let body = DispatchRequestBody::RevocationIntent {
            dispatch_id: dispatch_id.to_owned(),
        };
        self.mutate(request_id, dispatch_id, body, |lifecycle, _record| {
            if matches!(
                lifecycle.phase,
                DispatchPhase::Stopped { .. } | DispatchPhase::Revoked { .. }
            ) {
                return Err(DispatchStoreError::InvalidTransition);
            }
            let resource_fencing_epoch = if lifecycle.phase == DispatchPhase::Prepared {
                _record.ozma_resource_fencing_epoch
            } else {
                lifecycle_resource_epoch(&lifecycle.phase)
            };
            lifecycle.phase = DispatchPhase::RevocationIntent {
                resource_fencing_epoch,
            };
            lifecycle.readiness = None;
            Ok(())
        })
    }

    /// Persist a newer fencing epoch before asking the provider to fence/drain.
    pub fn record_fence_intent(
        &mut self,
        request_id: &str,
        dispatch_id: &str,
        required_epoch: u64,
    ) -> Result<DispatchMutationReply, DispatchStoreError> {
        let body = DispatchRequestBody::FenceIntent {
            dispatch_id: dispatch_id.to_owned(),
            required_epoch,
        };
        self.mutate(request_id, dispatch_id, body, |lifecycle, _record| {
            let (previous_epoch, purpose) = match lifecycle.phase {
                DispatchPhase::LaunchIssued {
                    resource_fencing_epoch,
                    ..
                } => (resource_fencing_epoch, FencePurpose::UncertainStart),
                DispatchPhase::StartIntent {
                    resource_fencing_epoch,
                    ..
                }
                | DispatchPhase::Uncertain {
                    resource_fencing_epoch,
                } => (resource_fencing_epoch, FencePurpose::UncertainStart),
                DispatchPhase::StopIntent {
                    resource_fencing_epoch,
                } => (resource_fencing_epoch, FencePurpose::Stop),
                DispatchPhase::RevocationIntent {
                    resource_fencing_epoch,
                } => (resource_fencing_epoch, FencePurpose::Revocation),
                _ => return Err(DispatchStoreError::InvalidTransition),
            };
            if required_epoch == 0 || required_epoch <= previous_epoch {
                return Err(DispatchStoreError::FenceEpochMismatch);
            }
            lifecycle.phase = DispatchPhase::FenceIntent {
                previous_epoch,
                required_epoch,
                purpose,
            };
            Ok(())
        })
    }

    /// Accept only an acknowledgement for the exact requested fencing epoch
    /// with all outstanding effects drained.
    pub fn record_fence_acknowledgement(
        &mut self,
        request_id: &str,
        dispatch_id: &str,
        accepted_epoch: u64,
        effects_drained: bool,
    ) -> Result<DispatchMutationReply, DispatchStoreError> {
        let body = DispatchRequestBody::FenceAcknowledged {
            dispatch_id: dispatch_id.to_owned(),
            accepted_epoch,
            effects_drained,
        };
        self.mutate(request_id, dispatch_id, body, |lifecycle, _record| {
            let (previous_epoch, required_epoch, purpose) = match lifecycle.phase {
                DispatchPhase::FenceIntent {
                    previous_epoch,
                    required_epoch,
                    purpose,
                } => (previous_epoch, required_epoch, purpose),
                _ => return Err(DispatchStoreError::InvalidTransition),
            };
            if accepted_epoch != required_epoch || accepted_epoch <= previous_epoch {
                return Err(DispatchStoreError::FenceEpochMismatch);
            }
            if !effects_drained {
                return Err(DispatchStoreError::EffectsNotDrained);
            }
            lifecycle.phase = DispatchPhase::Fenced {
                previous_epoch,
                accepted_epoch,
                purpose,
            };
            Ok(())
        })
    }

    pub fn record_stopped(
        &mut self,
        request_id: &str,
        dispatch_id: &str,
    ) -> Result<DispatchMutationReply, DispatchStoreError> {
        self.finish_fence(request_id, dispatch_id, false)
    }

    pub fn record_revoked(
        &mut self,
        request_id: &str,
        dispatch_id: &str,
    ) -> Result<DispatchMutationReply, DispatchStoreError> {
        self.finish_fence(request_id, dispatch_id, true)
    }

    fn finish_fence(
        &mut self,
        request_id: &str,
        dispatch_id: &str,
        revoked: bool,
    ) -> Result<DispatchMutationReply, DispatchStoreError> {
        let body = if revoked {
            DispatchRequestBody::Revoked {
                dispatch_id: dispatch_id.to_owned(),
            }
        } else {
            DispatchRequestBody::Stopped {
                dispatch_id: dispatch_id.to_owned(),
            }
        };
        self.mutate(request_id, dispatch_id, body, |lifecycle, _record| {
            let (accepted_epoch, purpose) = match lifecycle.phase {
                DispatchPhase::Fenced {
                    accepted_epoch,
                    purpose,
                    ..
                } => (accepted_epoch, purpose),
                _ => return Err(DispatchStoreError::InvalidTransition),
            };
            match (revoked, purpose) {
                (true, FencePurpose::Revocation) => {
                    lifecycle.phase = DispatchPhase::Revoked { accepted_epoch };
                }
                (false, FencePurpose::Stop | FencePurpose::UncertainStart) => {
                    lifecycle.phase = DispatchPhase::Stopped { accepted_epoch };
                }
                _ => return Err(DispatchStoreError::InvalidTransition),
            }
            Ok(())
        })
    }

    fn mutate<F>(
        &mut self,
        request_id: &str,
        dispatch_id: &str,
        request: DispatchRequestBody,
        transition: F,
    ) -> Result<DispatchMutationReply, DispatchStoreError>
    where
        F: FnOnce(
            &mut DispatchLifecycle,
            &CapabilityDispatchRecord,
        ) -> Result<(), DispatchStoreError>,
    {
        validate_request_id(request_id).map_err(|_| DispatchStoreError::InvalidRequestId)?;
        let record = self
            .records
            .get(dispatch_id)
            .ok_or(DispatchStoreError::DispatchNotFound)?;
        let key = dispatch_request_key(request_id, record);
        let request_digest = dispatch_mutation_digest(request_id, &request)?;
        if let Some(receipt) = self.receipts.get(&key) {
            if receipt.request_digest != request_digest || receipt.request != request {
                return Err(DispatchStoreError::RequestIdReuse);
            }
            if let PersistOutcome::RenamedBeforeDirectorySync(error) = self.persist(
                self.revision,
                &self.records,
                &self.lifecycles,
                &self.receipts,
            )? {
                return Err(DispatchStoreError::DurabilityUncertain(error));
            }
            return Ok(DispatchMutationReply {
                revision: receipt.revision,
                lifecycle_revision: receipt.lifecycle_revision,
                replayed: true,
            });
        }
        if matches!(request, DispatchRequestBody::Prepare { .. }) {
            return Err(DispatchStoreError::RequestIdReuse);
        }
        let mut lifecycles = self.lifecycles.clone();
        let lifecycle = lifecycles
            .get_mut(dispatch_id)
            .ok_or(DispatchStoreError::Corrupt)?;
        let record = self
            .records
            .get(dispatch_id)
            .ok_or(DispatchStoreError::Corrupt)?;
        let mut lifecycle_candidate = lifecycle.clone();
        // Readiness validation also needs the immutable record. Other transitions
        // ignore it, but share the same persisted-receipt path.
        transition(&mut lifecycle_candidate, record)?;
        lifecycle_candidate.revision = lifecycle_candidate
            .revision
            .checked_add(1)
            .ok_or(DispatchStoreError::RevisionExhausted)?;
        let lifecycle_revision = lifecycle_candidate.revision;
        *lifecycle = lifecycle_candidate;
        let revision = self
            .revision
            .checked_add(1)
            .ok_or(DispatchStoreError::RevisionExhausted)?;
        let receipt = DispatchReceipt {
            key: key.clone(),
            request_digest,
            request: request.clone(),
            dispatch_id: dispatch_id.to_owned(),
            revision,
            lifecycle_revision,
        };
        let mut receipts = self.receipts.clone();
        receipts.insert(key, receipt);
        let persist_outcome = self.persist(revision, &self.records, &lifecycles, &receipts)?;
        self.revision = revision;
        self.lifecycles = lifecycles;
        self.receipts = receipts;
        if matches!(
            self.lifecycles
                .get(dispatch_id)
                .map(|lifecycle| &lifecycle.phase),
            Some(DispatchPhase::Stopped { .. } | DispatchPhase::Revoked { .. })
        ) {
            self.recovery_required.remove(dispatch_id);
        }
        if let PersistOutcome::RenamedBeforeDirectorySync(error) = persist_outcome {
            return Err(DispatchStoreError::DurabilityUncertain(error));
        }
        Ok(DispatchMutationReply {
            revision,
            lifecycle_revision,
            replayed: false,
        })
    }

    fn persist(
        &self,
        revision: u64,
        records: &DispatchRecords,
        lifecycles: &DispatchLifecycles,
        receipts: &DispatchReceipts,
    ) -> Result<PersistOutcome, DispatchStoreError> {
        let persisted = PersistedDispatchSnapshot {
            format_version: DISPATCH_STORE_VERSION,
            revision,
            records: records.values().cloned().collect(),
            lifecycles: lifecycles
                .iter()
                .map(|(dispatch_id, lifecycle)| StoredDispatchLifecycle {
                    dispatch_id: dispatch_id.clone(),
                    lifecycle: lifecycle.clone(),
                })
                .collect(),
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

fn dispatch_request_key(request_id: &str, record: &CapabilityDispatchRecord) -> DispatchRequestKey {
    DispatchRequestKey {
        principal_mesh: record.principal.mesh.clone(),
        principal_id: record.principal.id.clone(),
        instance_mesh: record.instance.mesh.clone(),
        instance_id: record.instance.id.clone(),
        session_mesh: record.session.mesh.clone(),
        session_id: record.session.id.clone(),
        request_id: request_id.to_owned(),
    }
}

fn dispatch_request_digest(
    request_id: &str,
    request: &DispatchRequestBody,
) -> Result<String, DispatchStoreError> {
    #[derive(Serialize)]
    struct TypedRequest<'a> {
        request_id: &'a str,
        request: &'a DispatchRequestBody,
    }
    let bytes = serde_json::to_vec(&TypedRequest {
        request_id,
        request,
    })
    .map_err(|_| DispatchStoreError::Corrupt)?;
    let digest = Sha256::digest(bytes);
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn dispatch_mutation_digest(
    request_id: &str,
    request: &DispatchRequestBody,
) -> Result<String, DispatchStoreError> {
    dispatch_request_digest(request_id, request)
}

fn lifecycle_resource_epoch(phase: &DispatchPhase) -> u64 {
    match phase {
        DispatchPhase::Prepared => 0,
        DispatchPhase::LaunchIssued {
            resource_fencing_epoch,
            ..
        }
        | DispatchPhase::StartIntent {
            resource_fencing_epoch,
            ..
        }
        | DispatchPhase::Uncertain {
            resource_fencing_epoch,
        }
        | DispatchPhase::StopIntent {
            resource_fencing_epoch,
        }
        | DispatchPhase::RevocationIntent {
            resource_fencing_epoch,
        }
        | DispatchPhase::ProcessObserved {
            resource_fencing_epoch,
            ..
        } => *resource_fencing_epoch,
        DispatchPhase::FenceIntent { required_epoch, .. }
        | DispatchPhase::Fenced {
            accepted_epoch: required_epoch,
            ..
        }
        | DispatchPhase::Stopped {
            accepted_epoch: required_epoch,
        }
        | DispatchPhase::Revoked {
            accepted_epoch: required_epoch,
        } => *required_epoch,
    }
}

fn lifecycle_requires_recovery(phase: &DispatchPhase) -> bool {
    !matches!(
        phase,
        DispatchPhase::Prepared | DispatchPhase::Stopped { .. } | DispatchPhase::Revoked { .. }
    )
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
) -> Result<(DispatchRecords, DispatchLifecycles, DispatchReceipts), DispatchStoreError> {
    if persisted.format_version != DISPATCH_STORE_VERSION
        || persisted.records.len() > MAX_DISPATCH_RECORDS
        || persisted.lifecycles.len() > MAX_DISPATCH_RECORDS
        || persisted.receipts.len() > MAX_DISPATCH_RECEIPTS
        || persisted.records.len() != persisted.lifecycles.len()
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
    let mut lifecycles = BTreeMap::new();
    for stored in &persisted.lifecycles {
        let record = records
            .get(&stored.dispatch_id)
            .ok_or(DispatchStoreError::Corrupt)?;
        validate_lifecycle(record, &stored.lifecycle)?;
        if lifecycles
            .insert(stored.dispatch_id.clone(), stored.lifecycle.clone())
            .is_some()
        {
            return Err(DispatchStoreError::Corrupt);
        }
    }
    let mut receipts = BTreeMap::new();
    let mut prepared_dispatch_ids = BTreeSet::new();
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
        validate_component(&receipt.key.session_mesh, "session mesh")
            .map_err(|_| DispatchStoreError::Corrupt)?;
        validate_component(&receipt.key.session_id, "session id")
            .map_err(|_| DispatchStoreError::Corrupt)?;
        validate_digest(&receipt.request_digest).map_err(|_| DispatchStoreError::Corrupt)?;
        if receipt.revision == 0
            || receipt.revision > persisted.revision
            || !records.contains_key(&receipt.dispatch_id)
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
            || receipt.key.session_mesh != record.session.mesh
            || receipt.key.session_id != record.session.id
        {
            return Err(DispatchStoreError::Corrupt);
        }
        let lifecycle = lifecycles
            .get(&receipt.dispatch_id)
            .ok_or(DispatchStoreError::Corrupt)?;
        if receipt.lifecycle_revision > lifecycle.revision
            || matches!(receipt.request, DispatchRequestBody::Prepare { .. })
                != (receipt.lifecycle_revision == 0)
            || request_dispatch_id(&receipt.request) != receipt.dispatch_id
        {
            return Err(DispatchStoreError::Corrupt);
        }
        if let DispatchRequestBody::Prepare { record: prepared } = &receipt.request {
            if prepared.as_ref() != record
                || !prepared_dispatch_ids.insert(receipt.dispatch_id.clone())
            {
                return Err(DispatchStoreError::Corrupt);
            }
        }
        let computed_digest = dispatch_request_digest(&receipt.key.request_id, &receipt.request)?;
        if computed_digest != receipt.request_digest {
            return Err(DispatchStoreError::Corrupt);
        }
    }
    if prepared_dispatch_ids.len() != records.len() {
        return Err(DispatchStoreError::Corrupt);
    }
    if persisted.revision
        < records.len() as u64 + lifecycles.values().map(|l| l.revision).sum::<u64>()
    {
        return Err(DispatchStoreError::Corrupt);
    }
    Ok((records, lifecycles, receipts))
}

fn request_dispatch_id(request: &DispatchRequestBody) -> &str {
    match request {
        DispatchRequestBody::Prepare { record } => &record.dispatch_id,
        DispatchRequestBody::Readiness { evidence } => &evidence.dispatch_id,
        DispatchRequestBody::StartIntent { dispatch_id, .. }
        | DispatchRequestBody::LaunchIssued { dispatch_id, .. }
        | DispatchRequestBody::ProcessObserved { dispatch_id, .. }
        | DispatchRequestBody::Uncertain { dispatch_id }
        | DispatchRequestBody::StopIntent { dispatch_id }
        | DispatchRequestBody::RevocationIntent { dispatch_id }
        | DispatchRequestBody::FenceIntent { dispatch_id, .. }
        | DispatchRequestBody::FenceAcknowledged { dispatch_id, .. }
        | DispatchRequestBody::Stopped { dispatch_id }
        | DispatchRequestBody::Revoked { dispatch_id } => dispatch_id,
    }
}

fn validate_lifecycle(
    record: &CapabilityDispatchRecord,
    lifecycle: &DispatchLifecycle,
) -> Result<(), DispatchStoreError> {
    let valid = match &lifecycle.phase {
        DispatchPhase::Prepared => lifecycle.revision == 0 && lifecycle.readiness.is_none(),
        DispatchPhase::LaunchIssued {
            generation,
            resource_lease_id,
            resource_fencing_epoch,
        } => {
            lifecycle.revision > 0
                && *generation > 0
                && resource_lease_id == &record.ozma_resource_lease_id
                && *resource_fencing_epoch == record.ozma_resource_fencing_epoch
                && lifecycle.readiness.is_none()
        }
        DispatchPhase::StartIntent {
            generation,
            resource_lease_id,
            resource_fencing_epoch,
        } => {
            lifecycle.revision > 0
                && *generation > 0
                && resource_lease_id == &record.ozma_resource_lease_id
                && *resource_fencing_epoch == record.ozma_resource_fencing_epoch
                && lifecycle.readiness.is_none()
        }
        DispatchPhase::ProcessObserved {
            resource_fencing_epoch,
            desired_revision,
            generation,
        } => {
            lifecycle.revision > 0
                && *resource_fencing_epoch == record.ozma_resource_fencing_epoch
                && *desired_revision > 0
                && *generation > 0
                && lifecycle
                    .readiness
                    .as_ref()
                    .is_none_or(|e| readiness_matches(record, e, *desired_revision, *generation))
        }
        DispatchPhase::Uncertain {
            resource_fencing_epoch,
        }
        | DispatchPhase::StopIntent {
            resource_fencing_epoch,
        }
        | DispatchPhase::RevocationIntent {
            resource_fencing_epoch,
        } => {
            lifecycle.revision > 0
                && lifecycle.readiness.is_none()
                && *resource_fencing_epoch >= record.ozma_resource_fencing_epoch
        }
        DispatchPhase::FenceIntent {
            previous_epoch,
            required_epoch,
            ..
        }
        | DispatchPhase::Fenced {
            previous_epoch,
            accepted_epoch: required_epoch,
            ..
        } => {
            lifecycle.revision > 0
                && lifecycle.readiness.is_none()
                && *previous_epoch >= record.ozma_resource_fencing_epoch
                && *required_epoch > *previous_epoch
                && *required_epoch > 0
        }
        DispatchPhase::Stopped { accepted_epoch } | DispatchPhase::Revoked { accepted_epoch } => {
            lifecycle.revision > 0
                && lifecycle.readiness.is_none()
                && *accepted_epoch > record.ozma_resource_fencing_epoch
        }
    };
    if valid {
        Ok(())
    } else {
        Err(DispatchStoreError::Corrupt)
    }
}

fn readiness_matches(
    record: &CapabilityDispatchRecord,
    evidence: &ReadinessEvidence,
    desired_revision: u64,
    generation: u64,
) -> bool {
    evidence.dispatch_id == record.dispatch_id
        && evidence.workload_id == record.ozma_workload_id
        && evidence.sdk_leases == record.sdk_leases
        && evidence.ozma_resource_lease_id == record.ozma_resource_lease_id
        && evidence.ozma_resource_fencing_epoch == record.ozma_resource_fencing_epoch
        && evidence.desired_revision == desired_revision
        && evidence.generation == generation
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
            schema_version: 6,
            controller_id: "controller-test".into(),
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
            sdk_leases: vec![
                SdkServiceDispatchLease {
                    resource_id: "pty".into(),
                    lease_id: "sdk-lease-1".into(),
                    use_kind: SdkLeaseUse::Exclusive,
                    epoch: Some(1),
                    scope_kind: SdkLeaseScopeKind::Session,
                    scope: SdkLeaseScope::Qualified(QualifiedRef {
                        mesh: "mesh-a".into(),
                        id: "session-1".into(),
                    }),
                },
                SdkServiceDispatchLease {
                    resource_id: "host-keys".into(),
                    lease_id: "sdk-lease-2".into(),
                    use_kind: SdkLeaseUse::Shared,
                    epoch: None,
                    scope_kind: SdkLeaseScopeKind::Principal,
                    scope: SdkLeaseScope::Qualified(QualifiedRef {
                        mesh: "mesh-a".into(),
                        id: "user-1".into(),
                    }),
                },
            ],
            ozma_workload_id: "workload-1".into(),
            ozma_resource_lease_id: "resource-lease-9".into(),
            ozma_resource_fencing_epoch: 12,
        }
    }

    fn prepared_store(path: &Path) -> CapabilityDispatchStore {
        let mut store = CapabilityDispatchStore::open(path).unwrap();
        store.prepare("prepare-1", record()).unwrap();
        store
    }

    fn issue_for_test(store: &mut CapabilityDispatchStore, dispatch_id: &str, generation: u64) {
        store
            .record_launch_issued(&format!("launch-{generation}"), dispatch_id, generation)
            .unwrap();
    }

    #[test]
    fn recovery_entries_are_ordered_and_mark_reopened_nonterminal_state() {
        let dir = fixture_dir();
        let path = dir.join("dispatch.json");
        let mut store = CapabilityDispatchStore::open(&path).unwrap();

        let mut later = record();
        later.dispatch_id = "dispatch-z".into();
        later.ozma_workload_id = "workload-z".into();
        later.ozma_resource_lease_id = "resource-lease-z".into();
        later.sdk_leases[0].lease_id = "sdk-lease-z".into();
        store.prepare("prepare-z", later).unwrap();

        let mut earlier = record();
        earlier.dispatch_id = "dispatch-a".into();
        earlier.ozma_workload_id = "workload-a".into();
        earlier.ozma_resource_lease_id = "resource-lease-a".into();
        earlier.sdk_leases[0].lease_id = "sdk-lease-a".into();
        store.prepare("prepare-a", earlier).unwrap();
        issue_for_test(&mut store, "dispatch-a", 7);
        store
            .record_start_intent("start-a", "dispatch-a", 7, "resource-lease-a", 12)
            .unwrap();
        drop(store);

        let reopened = CapabilityDispatchStore::open(&path).unwrap();
        let entries = reopened.recovery_entries();
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.record.dispatch_id.as_str())
                .collect::<Vec<_>>(),
            ["dispatch-a", "dispatch-z"]
        );
        assert!(entries[0].recovery_required);
        assert!(matches!(
            entries[0].lifecycle.phase,
            DispatchPhase::StartIntent { .. }
        ));
        assert!(!entries[1].recovery_required);
        assert_eq!(entries[1].lifecycle.phase, DispatchPhase::Prepared);
        fs::remove_dir_all(dir).unwrap();
    }

    fn ready_evidence(outcome: ReadinessOutcome) -> ReadinessEvidence {
        ReadinessEvidence {
            dispatch_id: "dispatch-1".into(),
            workload_id: "workload-1".into(),
            desired_revision: 3,
            generation: 7,
            sdk_leases: vec![
                SdkServiceDispatchLease {
                    resource_id: "pty".into(),
                    lease_id: "sdk-lease-1".into(),
                    use_kind: SdkLeaseUse::Exclusive,
                    epoch: Some(1),
                    scope_kind: SdkLeaseScopeKind::Session,
                    scope: SdkLeaseScope::Qualified(QualifiedRef {
                        mesh: "mesh-a".into(),
                        id: "session-1".into(),
                    }),
                },
                SdkServiceDispatchLease {
                    resource_id: "host-keys".into(),
                    lease_id: "sdk-lease-2".into(),
                    use_kind: SdkLeaseUse::Shared,
                    epoch: None,
                    scope_kind: SdkLeaseScopeKind::Principal,
                    scope: SdkLeaseScope::Qualified(QualifiedRef {
                        mesh: "mesh-a".into(),
                        id: "user-1".into(),
                    }),
                },
            ],
            ozma_resource_lease_id: "resource-lease-9".into(),
            ozma_resource_fencing_epoch: 12,
            outcome,
        }
    }

    #[test]
    fn keeps_sdk_and_ozma_lease_identities_separate() {
        let record = record();
        record.validate().unwrap();
        let value = serde_json::to_value(&record).unwrap();
        assert_eq!(value["sdk_leases"][0]["resource_id"], "pty");
        assert_eq!(value["sdk_leases"][0]["lease_id"], "sdk-lease-1");
        assert_eq!(value["sdk_leases"][0]["epoch"], 1);
        assert_eq!(value["ozma_resource_lease_id"], "resource-lease-9");
        assert_ne!(
            value["sdk_leases"][0]["lease_id"],
            value["ozma_resource_lease_id"]
        );
        let readiness = serde_json::to_value(ready_evidence(ReadinessOutcome::Ready)).unwrap();
        assert_eq!(readiness["sdk_leases"][0]["resource_id"], "pty");
        assert_eq!(readiness["sdk_leases"][0]["lease_id"], "sdk-lease-1");
        assert_eq!(readiness["sdk_leases"][0]["epoch"], 1);
        assert_eq!(readiness["sdk_leases"][0]["scope_kind"], "session");
        assert_eq!(readiness["sdk_leases"][0]["scope"]["mesh"], "mesh-a");
        assert_eq!(readiness["sdk_leases"][1]["resource_id"], "host-keys");
        assert_eq!(readiness["sdk_leases"][1]["scope_kind"], "principal");
        assert_eq!(readiness["ozma_resource_lease_id"], "resource-lease-9");
        assert_eq!(readiness["ozma_resource_fencing_epoch"], 12);
        assert_ne!(
            readiness["sdk_leases"][0]["lease_id"],
            readiness["ozma_resource_lease_id"]
        );
        assert_eq!(value["principal"]["mesh"], "mesh-a");
        assert_eq!(value["session"]["id"], "session-1");
    }

    #[test]
    fn readiness_must_echo_exact_sdk_lease_epochs() {
        let record = record();
        let evidence = ready_evidence(ReadinessOutcome::Ready);
        assert!(readiness_matches(&record, &evidence, 3, 7));
        let mut mismatched_epoch = evidence;
        mismatched_epoch.sdk_leases[0].epoch = Some(2);
        assert!(!readiness_matches(&record, &mismatched_epoch, 3, 7));
    }

    #[test]
    fn sdk_lease_epoch_is_required_only_for_exclusive_use() {
        let mut lease = record().sdk_leases.remove(0);
        lease.epoch = None;
        assert!(lease.validate().is_err());
        lease.epoch = Some(0);
        assert!(lease.validate().is_err());
        lease.use_kind = SdkLeaseUse::Shared;
        lease.epoch = None;
        assert!(lease.validate().is_ok());
        lease.epoch = Some(1);
        assert!(lease.validate().is_err());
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
        if let SdkLeaseScope::Qualified(scope) = &mut scope.sdk_leases[0].scope {
            scope.id = "session@mesh-a".into();
        }
        assert_eq!(
            scope.validate(),
            Err(DispatchRecordError::Invalid("qualified id"))
        );

        let mut misbound = record();
        misbound.sdk_leases[0].scope_kind = SdkLeaseScopeKind::Principal;
        assert_eq!(
            misbound.validate(),
            Err(DispatchRecordError::Invalid("SDK lease scope binding"))
        );
    }

    #[test]
    fn validates_each_resource_lease_binding_and_rejects_duplicate_resources() {
        let mut mismatched_scope = record();
        mismatched_scope.sdk_leases[1].scope = SdkLeaseScope::Qualified(QualifiedRef {
            mesh: "mesh-b".into(),
            id: "user-1".into(),
        });
        assert_eq!(
            mismatched_scope.validate(),
            Err(DispatchRecordError::Invalid("SDK lease scope binding"))
        );

        let mut duplicate_resource = record();
        duplicate_resource.sdk_leases[1].resource_id = "pty".into();
        assert_eq!(
            duplicate_resource.validate(),
            Err(DispatchRecordError::Invalid("duplicate SDK lease resource"))
        );

        let mut empty = record();
        empty.sdk_leases.clear();
        assert_eq!(
            empty.validate(),
            Err(DispatchRecordError::Invalid("SDK lease bindings"))
        );

        let mut zero_epoch = record();
        zero_epoch.sdk_leases[0].epoch = Some(0);
        assert_eq!(
            zero_epoch.validate(),
            Err(DispatchRecordError::Invalid("SDK lease epoch"))
        );

        let mut legacy = serde_json::to_value(record()).unwrap();
        legacy["sdk_leases"][0]
            .as_object_mut()
            .unwrap()
            .remove("epoch");
        assert!(serde_json::from_value::<CapabilityDispatchRecord>(legacy).is_err());
    }

    #[test]
    fn binds_mesh_wide_sdk_lease_scope_as_a_mesh_id_string() {
        let mut mesh_scope = record();
        mesh_scope.sdk_leases.push(SdkServiceDispatchLease {
            resource_id: "shared-cache".into(),
            lease_id: "sdk-mesh-lease".into(),
            use_kind: SdkLeaseUse::Shared,
            epoch: None,
            scope_kind: SdkLeaseScopeKind::Mesh,
            scope: SdkLeaseScope::Mesh("mesh-a".into()),
        });
        mesh_scope.validate().unwrap();
        let encoded = serde_json::to_value(&mesh_scope).unwrap();
        assert_eq!(encoded["sdk_leases"][2]["scope_kind"], "mesh");
        assert_eq!(encoded["sdk_leases"][2]["scope"], "mesh-a");

        let mut other_mesh_domain = mesh_scope.clone();
        other_mesh_domain.sdk_leases[2].scope = SdkLeaseScope::Mesh("shared-domain-a".into());
        other_mesh_domain.validate().unwrap();

        let mut wrong_shape = mesh_scope;
        wrong_shape.sdk_leases[2].scope = SdkLeaseScope::Qualified(QualifiedRef {
            mesh: "mesh-a".into(),
            id: "mesh-a".into(),
        });
        assert_eq!(
            wrong_shape.validate(),
            Err(DispatchRecordError::Invalid("SDK lease scope binding"))
        );
    }

    #[test]
    fn rejects_unknown_versions_and_unknown_fields() {
        let mut newer = record();
        newer.schema_version = 5;
        assert_eq!(
            newer.validate(),
            Err(DispatchRecordError::UnsupportedVersion)
        );

        let mut value = serde_json::to_value(record()).unwrap();
        value["sdk_leases"][0]["flattened_identity"] = serde_json::json!("wrong");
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

        let persisted: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(persisted["format_version"], DISPATCH_STORE_VERSION);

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
    fn receipt_scope_keeps_qualified_session_and_mesh_identity() {
        let dir = fixture_dir();
        let path = dir.join("dispatch.json");
        let mut store = CapabilityDispatchStore::open(&path).unwrap();
        store.prepare("same-request", record()).unwrap();

        let mut another_session = record();
        another_session.dispatch_id = "dispatch-session-2".into();
        another_session.session.id = "session-2".into();
        if let SdkLeaseScope::Qualified(scope) = &mut another_session.sdk_leases[0].scope {
            scope.id = "session-2".into();
        }
        let session_reply = store.prepare("same-request", another_session).unwrap();
        assert!(!session_reply.replayed);

        let mut another_mesh = record();
        another_mesh.dispatch_id = "dispatch-mesh-b".into();
        another_mesh.principal.mesh = "mesh-b".into();
        another_mesh.instance.mesh = "mesh-b".into();
        another_mesh.session.mesh = "mesh-b".into();
        another_mesh.sdk_leases[0].scope = SdkLeaseScope::Qualified(QualifiedRef {
            mesh: "mesh-b".into(),
            id: "session-1".into(),
        });
        another_mesh.sdk_leases[1].scope = SdkLeaseScope::Qualified(QualifiedRef {
            mesh: "mesh-b".into(),
            id: "user-1".into(),
        });
        let mesh_reply = store.prepare("same-request", another_mesh).unwrap();
        assert!(!mesh_reply.replayed);
        assert_eq!(store.revision(), 3);
        drop(store);

        let reopened = CapabilityDispatchStore::open(&path).unwrap();
        assert!(reopened.get("dispatch-session-2").is_some());
        assert!(reopened.get("dispatch-mesh-b").is_some());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn process_observation_does_not_imply_readiness_and_readiness_is_identity_bound() {
        let dir = fixture_dir();
        let path = dir.join("dispatch.json");
        let mut store = prepared_store(&path);
        assert!(matches!(
            store.record_process_observed("observe-too-early", "dispatch-1", 3, 7),
            Err(DispatchStoreError::InvalidTransition)
        ));
        assert!(matches!(
            store.record_readiness("ready-too-early", ready_evidence(ReadinessOutcome::Ready)),
            Err(DispatchStoreError::InvalidTransition)
        ));
        issue_for_test(&mut store, "dispatch-1", 7);
        assert!(matches!(
            store.record_start_intent("start-wrong-epoch", "dispatch-1", 7, "resource-lease-9", 11),
            Err(DispatchStoreError::FenceEpochMismatch)
        ));

        store
            .record_start_intent("start-1", "dispatch-1", 7, "resource-lease-9", 12)
            .unwrap();
        assert!(!store.recovery_required("dispatch-1"));
        store
            .record_process_observed("observe-1", "dispatch-1", 3, 7)
            .unwrap();
        assert!(!store.recovery_required("dispatch-1"));
        let lifecycle = store.lifecycle("dispatch-1").unwrap();
        assert!(matches!(
            lifecycle.phase,
            DispatchPhase::ProcessObserved { .. }
        ));
        assert_eq!(lifecycle.readiness, None);

        let mut mismatched = ready_evidence(ReadinessOutcome::Ready);
        mismatched.generation = 6;
        assert!(matches!(
            store.record_readiness("ready-bad", mismatched),
            Err(DispatchStoreError::InvalidEvidence)
        ));
        store
            .record_readiness("ready-1", ready_evidence(ReadinessOutcome::Ready))
            .unwrap();
        assert!(matches!(
            store.lifecycle("dispatch-1").unwrap().phase,
            DispatchPhase::ProcessObserved { .. }
        ));
        assert_eq!(
            store.lifecycle("dispatch-1").unwrap().readiness,
            Some(ready_evidence(ReadinessOutcome::Ready))
        );
        drop(store);

        let reopened = CapabilityDispatchStore::open(&path).unwrap();
        assert!(reopened.recovery_required("dispatch-1"));
        assert_eq!(
            reopened.lifecycle("dispatch-1").unwrap().readiness,
            Some(ready_evidence(ReadinessOutcome::Ready))
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unfinished_start_reopens_as_recovery_required_and_requires_fence_before_stop() {
        let dir = fixture_dir();
        let path = dir.join("dispatch.json");
        let mut store = prepared_store(&path);
        issue_for_test(&mut store, "dispatch-1", 7);
        store
            .record_start_intent("start-1", "dispatch-1", 7, "resource-lease-9", 12)
            .unwrap();
        drop(store);

        let mut reopened = CapabilityDispatchStore::open(&path).unwrap();
        assert!(reopened.recovery_required("dispatch-1"));
        assert!(matches!(
            reopened.record_stopped("stop-early", "dispatch-1"),
            Err(DispatchStoreError::InvalidTransition)
        ));
        reopened
            .record_fence_intent("fence-intent", "dispatch-1", 13)
            .unwrap();
        assert!(matches!(
            reopened.record_fence_acknowledgement("fence-wrong", "dispatch-1", 14, true),
            Err(DispatchStoreError::FenceEpochMismatch)
        ));
        assert!(matches!(
            reopened.record_fence_acknowledgement("fence-not-drained", "dispatch-1", 13, false),
            Err(DispatchStoreError::EffectsNotDrained)
        ));
        assert!(matches!(
            reopened.lifecycle("dispatch-1").unwrap().phase,
            DispatchPhase::FenceIntent {
                required_epoch: 13,
                ..
            }
        ));
        reopened
            .record_fence_acknowledgement("fence-ack", "dispatch-1", 13, true)
            .unwrap();
        assert!(matches!(
            reopened.lifecycle("dispatch-1").unwrap().phase,
            DispatchPhase::Fenced {
                accepted_epoch: 13,
                ..
            }
        ));
        reopened
            .record_stopped("stop-complete", "dispatch-1")
            .unwrap();
        assert!(matches!(
            reopened.lifecycle("dispatch-1").unwrap().phase,
            DispatchPhase::Stopped { accepted_epoch: 13 }
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn launch_issued_crash_reopens_fail_closed_and_requires_fence() {
        let dir = fixture_dir();
        let path = dir.join("dispatch.json");
        let mut store = prepared_store(&path);
        store
            .record_launch_issued("launch-7", "dispatch-1", 7)
            .unwrap();
        assert!(matches!(
            store.record_start_intent(
                "start-wrong-generation",
                "dispatch-1",
                8,
                "resource-lease-9",
                12
            ),
            Err(DispatchStoreError::InvalidTransition)
        ));
        drop(store);

        let mut reopened = CapabilityDispatchStore::open(&path).unwrap();
        assert!(reopened.recovery_required("dispatch-1"));
        assert!(matches!(
            reopened.lifecycle("dispatch-1").unwrap().phase,
            DispatchPhase::LaunchIssued {
                generation: 7,
                resource_fencing_epoch: 12,
                ..
            }
        ));
        assert!(matches!(
            reopened.record_start_intent("start-retry", "dispatch-1", 7, "resource-lease-9", 12),
            Err(DispatchStoreError::InvalidTransition)
        ));
        assert!(matches!(
            reopened.record_process_observed("observe-stale", "dispatch-1", 3, 7),
            Err(DispatchStoreError::InvalidTransition)
        ));
        reopened
            .record_fence_intent("fence-intent", "dispatch-1", 13)
            .unwrap();
        assert!(matches!(
            reopened.lifecycle("dispatch-1").unwrap().phase,
            DispatchPhase::FenceIntent {
                purpose: FencePurpose::UncertainStart,
                ..
            }
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn mutation_exact_replay_survives_later_phase_and_changed_body_conflicts() {
        let dir = fixture_dir();
        let path = dir.join("dispatch.json");
        let mut store = prepared_store(&path);
        issue_for_test(&mut store, "dispatch-1", 7);
        let first = store
            .record_start_intent("start-1", "dispatch-1", 7, "resource-lease-9", 12)
            .unwrap();
        store
            .record_process_observed("observe-1", "dispatch-1", 3, 7)
            .unwrap();
        let replay = store
            .record_start_intent("start-1", "dispatch-1", 7, "resource-lease-9", 12)
            .unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.lifecycle_revision, first.lifecycle_revision);
        assert!(matches!(
            store.record_start_intent("start-1", "dispatch-1", 7, "resource-lease-9", 5),
            Err(DispatchStoreError::RequestIdReuse)
        ));
        drop(store);
        let reopened = CapabilityDispatchStore::open(&path).unwrap();
        assert!(matches!(
            reopened.lifecycle("dispatch-1").unwrap().phase,
            DispatchPhase::ProcessObserved { generation: 7, .. }
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn stop_and_revoke_terminal_states_require_fence_and_drain() {
        let dir = fixture_dir();
        let path = dir.join("dispatch.json");
        let mut store = prepared_store(&path);
        assert!(matches!(
            store.record_stop_intent("stop-prepared", "dispatch-1"),
            Err(DispatchStoreError::InvalidTransition)
        ));
        store
            .record_revocation_intent("revoke-1", "dispatch-1")
            .unwrap();
        assert!(matches!(
            store.record_revoked("revoke-early", "dispatch-1"),
            Err(DispatchStoreError::InvalidTransition)
        ));
        store
            .record_fence_intent("revoke-fence", "dispatch-1", 13)
            .unwrap();
        store
            .record_fence_acknowledgement("revoke-ack", "dispatch-1", 13, true)
            .unwrap();
        store
            .record_revoked("revoke-complete", "dispatch-1")
            .unwrap();
        assert!(matches!(
            store.lifecycle("dispatch-1").unwrap().phase,
            DispatchPhase::Revoked { accepted_epoch: 13 }
        ));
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
