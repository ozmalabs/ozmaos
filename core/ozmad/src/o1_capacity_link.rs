//! Durable composition link between local admission and the ResourceLease graph.
//!
//! This is reservation accounting only. It deliberately has no workload start
//! path: callers must not enable O1 effects until trusted grants, membership,
//! fresh observations, and an enforcing backend are composed.

use crate::admission::MonotonicClock;
use crate::admission::{
    AdmissionDisposition, AdmissionError, LocalAdmissionController, LocalAdmissionRequest,
    MinimumEnforcement, ReservationState, ResourceClaim, ResourceDimension,
};
use crate::local_lease_coordinator::{LocalLeaseCoordinator, LocalLeaseCoordinatorError};
use crate::resource_graph_lease::{
    FenceAcknowledgement, FenceCommand, LeasePhase, ResourceLease, ResourceLeaseRequest,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const CALLER: &str = "o1-resource-lease-v1";
const FORMAT: u32 = 1;
const MAX_BYTES: u64 = 8 * 1024 * 1024;
const MAX_RESOURCE_LEASE_TTL_MS: u64 = 300_000;
static TEMP_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum LinkPhase {
    Intent,
    AdmissionHeld {
        reservation_id: String,
    },
    GraphLinked {
        reservation_id: String,
        lease_id: String,
    },
    FencePending {
        reservation_id: String,
        lease_id: String,
        command: FenceCommandRecord,
    },
    GraphFenced {
        reservation_id: String,
        lease_id: String,
        command: FenceCommandRecord,
        acknowledgement: FenceAcknowledgementRecord,
    },
    Released {
        reservation_id: String,
        lease_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FenceCommandRecord {
    lease_id: String,
    node_id: String,
    previous_token: u64,
    required_token: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FenceAcknowledgementRecord {
    node_id: String,
    accepted_token: u64,
    outstanding_effects_drained: bool,
}

impl From<&FenceAcknowledgement> for FenceAcknowledgementRecord {
    fn from(ack: &FenceAcknowledgement) -> Self {
        Self {
            node_id: ack.node_id.clone(),
            accepted_token: ack.accepted_token,
            outstanding_effects_drained: ack.outstanding_effects_drained,
        }
    }
}

impl From<&FenceCommand> for FenceCommandRecord {
    fn from(c: &FenceCommand) -> Self {
        Self {
            lease_id: c.lease_id.clone(),
            node_id: c.node_id.clone(),
            previous_token: c.previous_token,
            required_token: c.required_token,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkRecord {
    request: ResourceLeaseRequest,
    admission_request: LocalAdmissionRequest,
    phase: LinkPhase,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JournalBody {
    format: u32,
    records: BTreeMap<String, LinkRecord>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JournalEnvelope {
    body: JournalBody,
    sha256: String,
}

/// Single-writer durable cross-journal saga. The file lock is held for the
/// lifetime of this object; ambiguity always retains both capacity holds.
pub struct O1CapacityLinkJournal {
    path: PathBuf,
    uid: u32,
    body: JournalBody,
    _lock: File,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum O1CapacityLinkPhase {
    Intent,
    AdmissionHeld,
    GraphLinked,
    FencePending,
    GraphFenced,
    Released,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct O1CapacityLinkObservation {
    pub request_id: String,
    pub phase: O1CapacityLinkPhase,
    pub lease_id: Option<String>,
}

#[derive(Debug)]
pub enum O1CapacityLinkError {
    Io(io::Error),
    Admission(AdmissionError),
    Graph(LocalLeaseCoordinatorError),
    Denied,
    Conflict,
    RecoveryRequired,
}

impl From<io::Error> for O1CapacityLinkError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<AdmissionError> for O1CapacityLinkError {
    fn from(e: AdmissionError) -> Self {
        Self::Admission(e)
    }
}
impl From<LocalLeaseCoordinatorError> for O1CapacityLinkError {
    fn from(e: LocalLeaseCoordinatorError) -> Self {
        Self::Graph(e)
    }
}

impl O1CapacityLinkJournal {
    pub fn open(path: impl Into<PathBuf>, uid: u32) -> Result<Self, O1CapacityLinkError> {
        let path = path.into();
        let parent = path.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "link journal has no parent")
        })?;
        let md = fs::symlink_metadata(parent)?;
        if !md.is_dir() || md.file_type().is_symlink() || md.uid() != uid || md.mode() & 0o077 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "link journal parent must be private and owned",
            )
            .into());
        }
        let lock_path = path.with_extension("lock");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(lock_path)?;
        let lock_md = lock.metadata()?;
        if !lock_md.is_file()
            || lock_md.uid() != uid
            || lock_md.nlink() != 1
            || lock_md.mode() & 0o077 != 0
            || unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "link journal already has a writer or unsafe lock",
            )
            .into());
        }
        let body = if path.exists() {
            read_body(&path, uid)?
        } else {
            JournalBody {
                format: FORMAT,
                records: BTreeMap::new(),
            }
        };
        let mut journal = Self {
            path,
            uid,
            body,
            _lock: lock,
        };
        if !journal.path.exists() {
            journal.persist()?;
        }
        Ok(journal)
    }

    /// Return exact request material for unresolved saga records. Startup does
    /// not currently invoke this automatically; callers can use it to drive
    /// explicit retry/reconciliation without guessing a request from IDs.
    pub fn pending_requests(&self) -> Vec<ResourceLeaseRequest> {
        self.body
            .records
            .values()
            .filter(|record| !matches!(record.phase, LinkPhase::Released { .. }))
            .map(|record| record.request.clone())
            .collect()
    }

    /// Return the sanitized state of one exact request without exposing its
    /// admission payload or allowing reconciliation to advance the saga.
    pub fn observe(&self, request_id: &str) -> Option<O1CapacityLinkObservation> {
        let record = self.body.records.get(request_id)?;
        if record.request.request_id != request_id {
            return None;
        }
        let (phase, lease_id) = match &record.phase {
            LinkPhase::Intent => (O1CapacityLinkPhase::Intent, None),
            LinkPhase::AdmissionHeld { .. } => (O1CapacityLinkPhase::AdmissionHeld, None),
            LinkPhase::GraphLinked { lease_id, .. } => {
                (O1CapacityLinkPhase::GraphLinked, Some(lease_id.clone()))
            }
            LinkPhase::FencePending { lease_id, .. } => {
                (O1CapacityLinkPhase::FencePending, Some(lease_id.clone()))
            }
            LinkPhase::GraphFenced { lease_id, .. } => {
                (O1CapacityLinkPhase::GraphFenced, Some(lease_id.clone()))
            }
            LinkPhase::Released { lease_id, .. } => {
                (O1CapacityLinkPhase::Released, Some(lease_id.clone()))
            }
        };
        Some(O1CapacityLinkObservation {
            request_id: request_id.to_owned(),
            phase,
            lease_id,
        })
    }

    /// Confirm that the durable link ties this request to the exact Resource
    /// Lease identity and immutable grant fields. This is observation only;
    /// it never makes a lease active or releases a reservation.
    pub fn lease_binding_matches(
        &self,
        request_id: &str,
        lease_id: &str,
        lease: &ResourceLease,
    ) -> bool {
        let Some(record) = self.body.records.get(request_id) else {
            return false;
        };
        let linked_lease_id = match &record.phase {
            LinkPhase::GraphLinked { lease_id, .. }
            | LinkPhase::FencePending { lease_id, .. }
            | LinkPhase::GraphFenced { lease_id, .. }
            | LinkPhase::Released { lease_id, .. } => lease_id,
            LinkPhase::Intent | LinkPhase::AdmissionHeld { .. } => return false,
        };
        let request = &record.request;
        record.request.request_id == request_id
            && linked_lease_id == lease_id
            && lease.lease_id == lease_id
            && lease.request_id == request_id
            && lease.owner == request.owner
            && lease.workload_digest == request.workload_digest
            && lease.policy_digest == request.policy_digest
            && lease.issuer == request.issuer
            && lease.claim == request.claim
            && lease.permitted_operations == request.permitted_operations
    }

    /// Admit into the existing controller, then grant the matching ResourceLease.
    /// Retries after any crash cut reuse exact durable inputs and graph idempotency.
    pub fn reserve<C: MonotonicClock>(
        &mut self,
        admission: &mut LocalAdmissionController<C>,
        graph: &mut LocalLeaseCoordinator,
        request: ResourceLeaseRequest,
        max_observation_age_ms: u64,
    ) -> Result<(String, ResourceLease), O1CapacityLinkError> {
        crate::resource_graph_lease::validate_resource_lease_request(
            &request,
            max_observation_age_ms,
        )
        .map_err(|_| O1CapacityLinkError::Conflict)?;
        let id = request.request_id.clone();
        if let Some(existing) = self.body.records.get(&id) {
            if existing.request != request {
                return Err(O1CapacityLinkError::Conflict);
            }
        } else {
            let snapshot = admission.snapshot()?;
            let admission_request = local_request(&request, snapshot.revision)?;
            let before = self.body.clone();
            self.body.records.insert(
                id.clone(),
                LinkRecord {
                    request: request.clone(),
                    admission_request,
                    phase: LinkPhase::Intent,
                },
            );
            if let Err(e) = self.persist() {
                self.body = before;
                return Err(e);
            }
        }
        let record = self
            .body
            .records
            .get(&id)
            .cloned()
            .ok_or(O1CapacityLinkError::Conflict)?;
        if matches!(record.phase, LinkPhase::Intent) {
            let receipt = match admission.admit(CALLER, record.admission_request.clone()) {
                Err(AdmissionError::RevisionConflict { .. }) => {
                    // The durable intent had not reached admission before a
                    // concurrent owner action advanced the controller. Rebase
                    // only this no-receipt case; exact receipt replay never
                    // takes this branch.
                    let revision = admission.snapshot()?.revision;
                    let mut next = self.body.clone();
                    next.records
                        .get_mut(&id)
                        .ok_or(O1CapacityLinkError::RecoveryRequired)?
                        .admission_request
                        .expected_revision = revision;
                    let prior = std::mem::replace(&mut self.body, next);
                    if let Err(error) = self.persist() {
                        self.body = prior;
                        return Err(error);
                    }
                    let rebased = self
                        .body
                        .records
                        .get(&id)
                        .ok_or(O1CapacityLinkError::RecoveryRequired)?
                        .admission_request
                        .clone();
                    admission.admit(CALLER, rebased)?
                }
                result => result?,
            };
            let reservation = match receipt.disposition {
                AdmissionDisposition::Granted(r) => r,
                AdmissionDisposition::Denied(_) => return Err(O1CapacityLinkError::Denied),
            };
            admission.commit_reservation(CALLER, &reservation.reservation_id)?;
            self.set_phase(
                &id,
                LinkPhase::AdmissionHeld {
                    reservation_id: reservation.reservation_id,
                },
            )?;
        }
        let record = self
            .body
            .records
            .get(&id)
            .cloned()
            .ok_or(O1CapacityLinkError::Conflict)?;
        let (reservation_id, linked_lease_id) = match record.phase {
            LinkPhase::AdmissionHeld { reservation_id } => (reservation_id, None),
            LinkPhase::GraphLinked {
                reservation_id,
                lease_id,
            } => (reservation_id, Some(lease_id)),
            LinkPhase::Intent => return Err(O1CapacityLinkError::RecoveryRequired),
            _ => return Err(O1CapacityLinkError::Conflict),
        };
        if let Some(lease_id) = linked_lease_id {
            let lease = graph
                .lease(&lease_id)
                .cloned()
                .ok_or(O1CapacityLinkError::RecoveryRequired)?;
            let local = admission
                .snapshot()?
                .reservations
                .into_iter()
                .find(|reservation| reservation.reservation_id == reservation_id)
                .ok_or(O1CapacityLinkError::RecoveryRequired)?;
            if local.state != ReservationState::Committed
                || !lease_matches_request(&lease, &record.request, local.expires_at_ms)
                || !graph.lease_boot_epoch_matches(&lease_id)
                || lease.expires_at_ms <= admission.monotonic_now_ms()?
            {
                return Err(O1CapacityLinkError::RecoveryRequired);
            }
            return Ok((reservation_id, lease));
        }
        let local = admission
            .snapshot()?
            .reservations
            .into_iter()
            .find(|reservation| reservation.reservation_id == reservation_id)
            .ok_or(O1CapacityLinkError::RecoveryRequired)?;
        if local.state != ReservationState::Committed {
            return Err(O1CapacityLinkError::RecoveryRequired);
        }
        let graph_now_ms = local
            .expires_at_ms
            .checked_sub(record.request.ttl_ms)
            .ok_or(O1CapacityLinkError::RecoveryRequired)?;
        let lease = graph.reserve(record.request.clone(), graph_now_ms, max_observation_age_ms)?;
        if !lease_matches_request(&lease, &record.request, local.expires_at_ms) {
            return Err(O1CapacityLinkError::RecoveryRequired);
        }
        self.set_phase(
            &id,
            LinkPhase::GraphLinked {
                reservation_id: reservation_id.clone(),
                lease_id: lease.lease_id.clone(),
            },
        )?;
        Ok((reservation_id, lease))
    }

    /// Persist fencing intent. The caller then performs backend fence/drain and
    /// calls `confirm_stopped`; no admission capacity is released at this stage.
    pub fn begin_fence<C: MonotonicClock>(
        &mut self,
        admission: &mut LocalAdmissionController<C>,
        graph: &mut LocalLeaseCoordinator,
        request_id: &str,
    ) -> Result<FenceCommand, O1CapacityLinkError> {
        let record = self
            .body
            .records
            .get(request_id)
            .cloned()
            .ok_or(O1CapacityLinkError::RecoveryRequired)?;
        let (reservation_id, lease_id, expected_command) = match record.phase {
            LinkPhase::GraphLinked {
                reservation_id,
                lease_id,
            } => (reservation_id, lease_id, None),
            LinkPhase::FencePending {
                reservation_id,
                lease_id,
                command,
            } => (reservation_id, lease_id, Some(command)),
            _ => return Err(O1CapacityLinkError::RecoveryRequired),
        };
        // Use the same checked monotonic clock that created the local hold.
        // A caller-supplied time could advance or regress the graph outside
        // the admission journal's clock domain.
        let now_ms = admission.monotonic_now_ms()?;
        let (_, command) = graph.begin_fence(&lease_id, now_ms)?;
        if let Some(expected) = expected_command {
            if expected != FenceCommandRecord::from(&command) {
                return Err(O1CapacityLinkError::RecoveryRequired);
            }
            return Ok(command);
        }
        self.set_phase(
            request_id,
            LinkPhase::FencePending {
                reservation_id,
                lease_id,
                command: (&command).into(),
            },
        )?;
        Ok(command)
    }

    /// Release local admission only after exact graph fence/drain confirmation
    /// and independent inventory proof that the workload cgroup is absent.
    pub fn confirm_stopped<C: MonotonicClock>(
        &mut self,
        admission: &mut LocalAdmissionController<C>,
        graph: &mut LocalLeaseCoordinator,
        request_id: &str,
        command: &FenceCommand,
        acknowledgement: &FenceAcknowledgement,
        workload_absent: bool,
    ) -> Result<(), O1CapacityLinkError> {
        let record = self
            .body
            .records
            .get(request_id)
            .cloned()
            .ok_or(O1CapacityLinkError::RecoveryRequired)?;
        if !workload_absent {
            return Err(O1CapacityLinkError::RecoveryRequired);
        }
        let (reservation_id, lease_id) = match record.phase {
            LinkPhase::FencePending {
                reservation_id,
                lease_id,
                command: saved,
            } => {
                if saved != FenceCommandRecord::from(command)
                    || !graph.confirm_fence(command, acknowledgement)?
                {
                    return Err(O1CapacityLinkError::RecoveryRequired);
                }
                self.set_phase(
                    request_id,
                    LinkPhase::GraphFenced {
                        reservation_id: reservation_id.clone(),
                        lease_id: lease_id.clone(),
                        command: saved,
                        acknowledgement: FenceAcknowledgementRecord::from(acknowledgement),
                    },
                )?;
                (reservation_id, lease_id)
            }
            LinkPhase::GraphFenced {
                reservation_id,
                lease_id,
                command: saved_command,
                acknowledgement: saved_ack,
            } => {
                if saved_command != FenceCommandRecord::from(command)
                    || saved_ack != FenceAcknowledgementRecord::from(acknowledgement)
                {
                    return Err(O1CapacityLinkError::RecoveryRequired);
                }
                (reservation_id, lease_id)
            }
            LinkPhase::Released { .. } => return Ok(()),
            _ => return Err(O1CapacityLinkError::RecoveryRequired),
        };
        let _ = (reservation_id, lease_id);
        self.finish_graph_fenced(admission, graph, request_id, true)
    }

    /// Finish a GraphFenced saga after reopen. The exact fence command and
    /// accepted drained acknowledgement are recovered from the link journal,
    /// revalidated idempotently against the durable graph, and then the local
    /// admission hold is released only with fresh workload-absence evidence.
    pub fn finish_graph_fenced<C: MonotonicClock>(
        &mut self,
        admission: &mut LocalAdmissionController<C>,
        graph: &mut LocalLeaseCoordinator,
        request_id: &str,
        workload_absent: bool,
    ) -> Result<(), O1CapacityLinkError> {
        if !workload_absent {
            return Err(O1CapacityLinkError::RecoveryRequired);
        }
        let record = self
            .body
            .records
            .get(request_id)
            .cloned()
            .ok_or(O1CapacityLinkError::RecoveryRequired)?;
        let (reservation_id, lease_id, command, acknowledgement) = match record.phase {
            LinkPhase::GraphFenced {
                reservation_id,
                lease_id,
                command,
                acknowledgement,
            } => (reservation_id, lease_id, command, acknowledgement),
            LinkPhase::Released { .. } => return Ok(()),
            _ => return Err(O1CapacityLinkError::RecoveryRequired),
        };
        let command = FenceCommand {
            lease_id: command.lease_id,
            node_id: command.node_id,
            previous_token: command.previous_token,
            required_token: command.required_token,
        };
        let acknowledgement = FenceAcknowledgement {
            node_id: acknowledgement.node_id,
            accepted_token: acknowledgement.accepted_token,
            outstanding_effects_drained: acknowledgement.outstanding_effects_drained,
        };
        let lease = graph
            .lease(&lease_id)
            .ok_or(O1CapacityLinkError::RecoveryRequired)?;
        if !matches!(
            lease.phase,
            LeasePhase::Released { fenced_at_token }
                if fenced_at_token >= command.required_token
        ) {
            return Err(O1CapacityLinkError::RecoveryRequired);
        }
        if !graph.confirm_fence(&command, &acknowledgement)? {
            return Err(O1CapacityLinkError::RecoveryRequired);
        }
        admission.release(CALLER, admission.revision(), &reservation_id)?;
        self.set_phase(
            request_id,
            LinkPhase::Released {
                reservation_id,
                lease_id,
            },
        )
    }

    fn set_phase(&mut self, id: &str, phase: LinkPhase) -> Result<(), O1CapacityLinkError> {
        let before = self.body.clone();
        self.body
            .records
            .get_mut(id)
            .ok_or(O1CapacityLinkError::RecoveryRequired)?
            .phase = phase;
        if let Err(e) = self.persist() {
            self.body = before;
            return Err(e);
        }
        Ok(())
    }

    fn persist(&mut self) -> Result<(), O1CapacityLinkError> {
        let parent = self.path.parent().expect("validated parent");
        let parent_md = fs::symlink_metadata(parent)?;
        if !parent_md.is_dir()
            || parent_md.file_type().is_symlink()
            || parent_md.uid() != self.uid
            || parent_md.mode() & 0o077 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsafe O1 capacity journal parent",
            )
            .into());
        }
        if self.body.records.len() > 4096 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "O1 capacity link history is full",
            )
            .into());
        }
        let body_bytes = serde_json::to_vec(&self.body)
            .map_err(|_| io::Error::other("link journal serialization failed"))?;
        let envelope = JournalEnvelope {
            body: self.body.clone(),
            sha256: format!("{:x}", Sha256::digest(body_bytes)),
        };
        let bytes = serde_json::to_vec(&envelope)
            .map_err(|_| io::Error::other("link journal serialization failed"))?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "O1 capacity link journal too large",
            )
            .into());
        }
        let sequence = TEMP_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut temp_name = self.path.as_os_str().to_os_string();
        temp_name.push(format!(".tmp-{}-{sequence}", std::process::id()));
        let temp = PathBuf::from(temp_name);
        let result = (|| -> io::Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&temp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temp, &self.path)?;
            File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result?;
        Ok(())
    }
}

fn local_request(
    request: &ResourceLeaseRequest,
    revision: u64,
) -> Result<LocalAdmissionRequest, O1CapacityLinkError> {
    if !(1..=MAX_RESOURCE_LEASE_TTL_MS).contains(&request.ttl_ms) {
        return Err(O1CapacityLinkError::Conflict);
    }
    let hard = MinimumEnforcement::Hard;
    let mut claims = BTreeMap::new();
    claims.insert(
        ResourceDimension::CpuMillis,
        ResourceClaim {
            units: request.claim.cpu_millis,
            minimum_enforcement: hard,
        },
    );
    claims.insert(
        ResourceDimension::MemoryBytes,
        ResourceClaim {
            units: request.claim.memory_bytes,
            minimum_enforcement: hard,
        },
    );
    claims.insert(
        ResourceDimension::ProcessCount,
        ResourceClaim {
            units: request.claim.process_count,
            minimum_enforcement: hard,
        },
    );
    let workload_id = format!("o1-{}", request.request_id);
    if workload_id.len() > crate::admission::MAX_WORKLOAD_ID_BYTES {
        return Err(O1CapacityLinkError::Conflict);
    }
    let admission_request = LocalAdmissionRequest {
        request_id: request.request_id.clone(),
        workload_id,
        expected_revision: revision,
        lease_ttl_ms: request.ttl_ms,
        claims,
        storage: None,
    };
    admission_request
        .validate()
        .map_err(|_| O1CapacityLinkError::Conflict)?;
    Ok(admission_request)
}

fn lease_matches_request(
    lease: &ResourceLease,
    request: &ResourceLeaseRequest,
    local_expires_at_ms: u64,
) -> bool {
    lease.request_id == request.request_id
        && lease.owner == request.owner
        && lease.workload_digest == request.workload_digest
        && lease.policy_digest == request.policy_digest
        && lease.issuer == request.issuer
        && lease.claim == request.claim
        && lease.permitted_operations == request.permitted_operations
        && lease.expires_at_ms == local_expires_at_ms
        && matches!(lease.phase, LeasePhase::Active)
}

fn read_body(path: &Path, uid: u32) -> io::Result<JournalBody> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options.open(path)?;
    let md = file.metadata()?;
    if !md.is_file()
        || md.nlink() != 1
        || md.uid() != uid
        || md.mode() & 0o077 != 0
        || md.len() == 0
        || md.len() > MAX_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe O1 capacity link journal",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "O1 capacity link journal too large",
        ));
    }
    let envelope: JournalEnvelope = serde_json::from_slice(&bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid O1 capacity link journal",
        )
    })?;
    let body = serde_json::to_vec(&envelope.body)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid O1 capacity link body"))?;
    if envelope.body.format != FORMAT || format!("{:x}", Sha256::digest(body)) != envelope.sha256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "O1 capacity link checksum mismatch",
        ));
    }
    if envelope.body.records.len() > 4096
        || envelope.body.records.iter().any(|(id, record)| {
            id != &record.request.request_id
                || record.admission_request.request_id != record.request.request_id
                || record.admission_request.lease_ttl_ms != record.request.ttl_ms
                || record.admission_request.workload_id
                    != format!("o1-{}", record.request.request_id)
                || match &record.phase {
                    LinkPhase::Intent => false,
                    LinkPhase::AdmissionHeld { reservation_id } => reservation_id.is_empty(),
                    LinkPhase::GraphLinked {
                        reservation_id,
                        lease_id,
                    }
                    | LinkPhase::Released {
                        reservation_id,
                        lease_id,
                    } => reservation_id.is_empty() || lease_id.is_empty(),
                    LinkPhase::GraphFenced {
                        reservation_id,
                        lease_id,
                        command,
                        acknowledgement,
                    } => {
                        reservation_id.is_empty()
                            || lease_id.is_empty()
                            || command.lease_id != *lease_id
                            || acknowledgement.node_id != command.node_id
                            || !acknowledgement.outstanding_effects_drained
                            || acknowledgement.accepted_token < command.required_token
                    }
                    LinkPhase::FencePending {
                        reservation_id,
                        lease_id,
                        command,
                    } => {
                        reservation_id.is_empty()
                            || lease_id.is_empty()
                            || command.lease_id != *lease_id
                    }
                }
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid O1 capacity link state",
        ));
    }
    Ok(envelope.body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::{CapacityObservation, EnforcementStrength, MonotonicClock};
    use crate::local_lease_coordinator::LocalLeaseCoordinator;
    use crate::resource_graph_lease::{DurableResourceGraphLeaseModel, ResourceBudgetObservation};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);
    #[derive(Clone)]
    struct Clock(std::sync::Arc<std::sync::atomic::AtomicU64>);
    impl MonotonicClock for Clock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    struct Fixture {
        dir: PathBuf,
        uid: u32,
        clock: std::sync::Arc<std::sync::atomic::AtomicU64>,
    }
    impl Fixture {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "ozma-o1-capacity-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            fs::create_dir(dir.join("links")).unwrap();
            fs::set_permissions(dir.join("links"), fs::Permissions::from_mode(0o700)).unwrap();
            Self {
                dir,
                uid: unsafe { libc::geteuid() },
                clock: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(100)),
            }
        }
        fn admission(&self) -> LocalAdmissionController<Clock> {
            let dims = [
                ResourceDimension::CpuMillis,
                ResourceDimension::MemoryBytes,
                ResourceDimension::ProcessCount,
                ResourceDimension::StorageBytes,
            ];
            let mut admission = LocalAdmissionController::open_persistent(
                self.dir.join("admission.json"),
                Clock(self.clock.clone()),
                dims.iter()
                    .map(|d| (*d, EnforcementStrength::Hard))
                    .collect(),
            )
            .unwrap();
            let observations =
                dims.into_iter()
                    .map(|d| {
                        (
                            d,
                            CapacityObservation::Known(match d {
                                ResourceDimension::CpuMillis => 900,
                                ResourceDimension::MemoryBytes
                                | ResourceDimension::StorageBytes => 1_000_000,
                                ResourceDimension::ProcessCount => 100,
                            }),
                        )
                    })
                    .collect();
            admission
                .update_observations(admission.revision(), observations)
                .unwrap();
            admission
        }
        fn runtime_admission(
            &self,
        ) -> LocalAdmissionController<crate::broker_runtime::RuntimeMonotonicClock> {
            let dims = [
                ResourceDimension::CpuMillis,
                ResourceDimension::MemoryBytes,
                ResourceDimension::ProcessCount,
                ResourceDimension::StorageBytes,
            ];
            let mut admission = LocalAdmissionController::open_persistent(
                self.dir.join("admission.json"),
                crate::broker_runtime::RuntimeMonotonicClock::new(),
                dims.iter()
                    .map(|dimension| (*dimension, EnforcementStrength::Hard))
                    .collect(),
            )
            .unwrap();
            let observations =
                dims.into_iter()
                    .map(|dimension| {
                        (
                            dimension,
                            CapacityObservation::Known(match dimension {
                                ResourceDimension::CpuMillis => 900,
                                ResourceDimension::MemoryBytes
                                | ResourceDimension::StorageBytes => 1_000_000,
                                ResourceDimension::ProcessCount => 100,
                            }),
                        )
                    })
                    .collect();
            admission
                .update_observations(admission.revision(), observations)
                .unwrap();
            admission
        }
        fn graph(&self) -> LocalLeaseCoordinator {
            let mut graph =
                DurableResourceGraphLeaseModel::open(self.dir.join("graph.json"), self.uid, 32)
                    .unwrap();
            graph
                .observe_node(ResourceBudgetObservation {
                    node_id: "node-a".into(),
                    budget: crate::placement_model::ResourceVector {
                        cpu_millis: 1000,
                        memory_bytes: 1_000_000,
                        process_count: 100,
                    },
                    observed_at_ms: 100,
                    age_ms_at_receipt: None,
                })
                .unwrap();
            LocalLeaseCoordinator::new(graph)
        }
        fn graph_at_boot(
            &self,
            boot_epoch: &str,
            now_ms: u64,
            observation_sequence: u64,
        ) -> LocalLeaseCoordinator {
            let mut graph = DurableResourceGraphLeaseModel::open_for_boot(
                self.dir.join("boot-graph.json"),
                self.uid,
                32,
                boot_epoch.to_owned(),
                now_ms,
            )
            .unwrap();
            graph
                .observe_node_sequence(
                    ResourceBudgetObservation {
                        node_id: "node-a".into(),
                        budget: crate::placement_model::ResourceVector {
                            cpu_millis: 1000,
                            memory_bytes: 1_000_000,
                            process_count: 100,
                        },
                        observed_at_ms: now_ms,
                        age_ms_at_receipt: None,
                    },
                    observation_sequence,
                )
                .unwrap();
            LocalLeaseCoordinator::new(graph)
        }
        fn graph_on_kernel_boot(&self, observation_sequence: u64) -> LocalLeaseCoordinator {
            let mut graph = DurableResourceGraphLeaseModel::open_on_kernel_boot(
                self.dir.join("boot-graph.json"),
                self.uid,
                32,
            )
            .unwrap();
            let now_ms = graph.last_now_ms().unwrap();
            graph
                .observe_node_sequence(
                    ResourceBudgetObservation {
                        node_id: "node-a".into(),
                        budget: crate::placement_model::ResourceVector {
                            cpu_millis: 1000,
                            memory_bytes: 1_000_000,
                            process_count: 100,
                        },
                        observed_at_ms: now_ms,
                        age_ms_at_receipt: None,
                    },
                    observation_sequence,
                )
                .unwrap();
            LocalLeaseCoordinator::new(graph)
        }
        fn journal(&self) -> O1CapacityLinkJournal {
            O1CapacityLinkJournal::open(self.link_path(), self.uid).unwrap()
        }
        fn link_path(&self) -> PathBuf {
            self.dir.join("links/links.json")
        }
    }

    fn request() -> ResourceLeaseRequest {
        ResourceLeaseRequest {
            request_id: "dispatch-1".into(),
            owner: "tenant.app".into(),
            workload_digest: "a".repeat(64),
            policy_digest: "b".repeat(64),
            issuer: "controller.test".into(),
            claim: crate::placement_model::ResourceVector {
                cpu_millis: 100,
                memory_bytes: 4096,
                process_count: 2,
            },
            permitted_operations: ["start".into(), "stop".into()].into(),
            ttl_ms: 10_000,
        }
    }

    fn reserve_fixture<C: MonotonicClock>(
        admission: &mut LocalAdmissionController<C>,
        graph: &mut LocalLeaseCoordinator,
        journal: &mut O1CapacityLinkJournal,
    ) -> (String, ResourceLease) {
        journal.reserve(admission, graph, request(), 500).unwrap()
    }

    #[test]
    fn reservation_is_exactly_linked_and_retry_is_idempotent() {
        let f = Fixture::new();
        let mut admission = f.admission();
        let mut graph = f.graph();
        let mut journal = f.journal();
        let (reservation_id, lease) = reserve_fixture(&mut admission, &mut graph, &mut journal);
        assert_eq!(journal.pending_requests(), vec![request()]);
        let (retry_reservation_id, retry_lease) = journal
            .reserve(&mut admission, &mut graph, request(), 500)
            .unwrap();
        assert_eq!(retry_reservation_id, reservation_id);
        assert_eq!(retry_lease, lease);
        let snapshot = admission.snapshot().unwrap();
        assert_eq!(
            snapshot
                .reservations
                .iter()
                .filter(|r| r.reservation_id == reservation_id)
                .count(),
            1
        );
        let hold = snapshot
            .reservations
            .iter()
            .find(|r| r.reservation_id == reservation_id)
            .unwrap();
        assert_eq!(
            hold.expires_at_ms, lease.expires_at_ms,
            "both journals must use the same lease expiry"
        );
        assert_eq!(graph.lease(&lease.lease_id), Some(&lease));
    }

    #[test]
    fn read_only_observation_exposes_only_phase_and_binding_check() {
        let f = Fixture::new();
        let mut admission = f.admission();
        let mut graph = f.graph();
        let mut journal = f.journal();
        let (_, lease) = reserve_fixture(&mut admission, &mut graph, &mut journal);

        let observation = journal.observe("dispatch-1").unwrap();
        assert_eq!(observation.request_id, "dispatch-1");
        assert_eq!(observation.phase, O1CapacityLinkPhase::GraphLinked);
        assert_eq!(
            observation.lease_id.as_deref(),
            Some(lease.lease_id.as_str())
        );
        assert!(journal.lease_binding_matches("dispatch-1", &lease.lease_id, &lease));
        assert!(!journal.lease_binding_matches("dispatch-1", "different-lease", &lease));
        assert!(journal.observe("missing-dispatch").is_none());

        let wire = serde_json::to_value(observation).unwrap();
        assert_eq!(wire.as_object().unwrap().len(), 3);
        assert!(wire.get("admission_request").is_none());
        assert!(wire.get("workload_digest").is_none());
    }

    #[test]
    fn paired_kernel_boot_reopen_replays_current_lease_without_clock_reset() {
        let f = Fixture::new();
        let mut graph = f.graph_on_kernel_boot(1);
        let mut admission = f.runtime_admission();
        let mut journal = f.journal();
        let (reservation_id, lease) = reserve_fixture(&mut admission, &mut graph, &mut journal);
        drop(journal);
        drop(graph);
        drop(admission);

        let mut graph = f.graph_on_kernel_boot(2);
        let mut admission = f.runtime_admission();
        let mut journal = f.journal();
        let (replayed_reservation_id, replayed_lease) = journal
            .reserve(&mut admission, &mut graph, request(), 500)
            .unwrap();
        assert_eq!(replayed_reservation_id, reservation_id);
        assert_eq!(replayed_lease, lease);
        let now_ms = crate::broker_runtime::RuntimeMonotonicClock::new()
            .try_now_ms()
            .unwrap();
        assert!(graph.authorize(
            &lease.lease_id,
            &lease.node_id,
            lease.lease_epoch,
            lease.fencing_token,
            "start",
            now_ms,
        ));
        assert_eq!(
            admission
                .snapshot()
                .unwrap()
                .reservations
                .iter()
                .find(|reservation| reservation.reservation_id == reservation_id)
                .unwrap()
                .state,
            ReservationState::Committed
        );
    }

    #[test]
    fn changed_boot_never_replays_old_authority_and_fences_before_releasing_holds() {
        let f = Fixture::new();
        let old_boot = "11111111-1111-1111-1111-111111111111";
        let new_boot = "22222222-2222-2222-2222-222222222222";
        let mut admission = f.admission();
        let mut graph = f.graph_at_boot(old_boot, 100, 1);
        let mut journal = f.journal();
        let (reservation_id, lease) = reserve_fixture(&mut admission, &mut graph, &mut journal);
        drop(journal);
        drop(graph);
        drop(admission);

        // CLOCK_BOOTTIME resets across host reboot. Reopen both authorities in
        // the new boot domain; the graph retains its lease but clears old
        // capacity until this fresh observation is committed.
        f.clock.store(5, Ordering::SeqCst);
        let mut admission = f.admission();
        let mut graph = f.graph_at_boot(new_boot, 5, 2);
        let mut journal = f.journal();
        assert!(!graph.lease_boot_epoch_matches(&lease.lease_id));
        assert!(!graph.authorize(
            &lease.lease_id,
            &lease.node_id,
            lease.lease_epoch,
            lease.fencing_token,
            "start",
            5,
        ));
        assert!(matches!(
            journal.reserve(&mut admission, &mut graph, request(), 500),
            Err(O1CapacityLinkError::RecoveryRequired)
        ));
        assert_eq!(
            admission
                .snapshot()
                .unwrap()
                .reservations
                .iter()
                .find(|reservation| reservation.reservation_id == reservation_id)
                .unwrap()
                .state,
            ReservationState::Committed,
            "old local capacity remains held while current authority is denied"
        );
        assert_eq!(
            graph.held_capacity(&lease.node_id),
            Some(crate::placement_model::ResourceVector {
                cpu_millis: 900,
                memory_bytes: 995_904,
                process_count: 98,
            })
        );

        let command = journal
            .begin_fence(&mut admission, &mut graph, &lease.request_id)
            .unwrap();
        let acknowledgement = FenceAcknowledgement {
            node_id: command.node_id.clone(),
            accepted_token: command.required_token,
            outstanding_effects_drained: true,
        };
        journal
            .confirm_stopped(
                &mut admission,
                &mut graph,
                &lease.request_id,
                &command,
                &acknowledgement,
                true,
            )
            .unwrap();
        assert_eq!(
            graph.lease(&lease.lease_id).unwrap().phase,
            LeasePhase::Released {
                fenced_at_token: command.required_token,
            }
        );
        assert!(graph.reclamation_receipt(&lease.lease_id).is_none());
        assert_eq!(
            admission
                .snapshot()
                .unwrap()
                .reservations
                .iter()
                .find(|reservation| reservation.reservation_id == reservation_id)
                .unwrap()
                .state,
            ReservationState::Released
        );
    }

    #[test]
    fn expired_graph_link_cannot_be_returned_as_a_successful_retry() {
        let f = Fixture::new();
        let mut admission = f.admission();
        let mut graph = f.graph();
        let mut journal = f.journal();
        let (reservation_id, lease) = reserve_fixture(&mut admission, &mut graph, &mut journal);
        f.clock.store(lease.expires_at_ms + 1, Ordering::SeqCst);
        assert!(matches!(
            journal.reserve(&mut admission, &mut graph, request(), 500),
            Err(O1CapacityLinkError::RecoveryRequired)
        ));
        assert_eq!(
            admission
                .snapshot()
                .unwrap()
                .reservations
                .iter()
                .find(|r| r.reservation_id == reservation_id)
                .unwrap()
                .state,
            ReservationState::Committed,
            "expired graph lease does not release the local hold"
        );
    }

    #[test]
    fn graph_grant_before_link_commit_recovers_exact_expiry() {
        let f = Fixture::new();
        let mut admission = f.admission();
        let mut graph = f.graph();
        let mut journal = f.journal();
        let (reservation_id, lease) = reserve_fixture(&mut admission, &mut graph, &mut journal);
        journal
            .set_phase(
                &lease.request_id,
                LinkPhase::AdmissionHeld {
                    reservation_id: reservation_id.clone(),
                },
            )
            .unwrap();
        drop(journal);
        drop(graph);
        drop(admission);
        let mut admission = f.admission();
        let mut graph = f.graph();
        let mut journal = f.journal();
        let (retry_reservation, retry_lease) = journal
            .reserve(&mut admission, &mut graph, request(), 500)
            .unwrap();
        assert_eq!(retry_reservation, reservation_id);
        assert_eq!(retry_lease, lease);
        assert_eq!(
            retry_lease.expires_at_ms,
            admission.snapshot().unwrap().reservations[0].expires_at_ms
        );
        assert!(matches!(
            journal.body.records["dispatch-1"].phase,
            LinkPhase::GraphLinked { .. }
        ));
    }

    #[test]
    fn graph_fence_before_link_intent_recovers_same_command_after_reopen() {
        let f = Fixture::new();
        let mut admission = f.admission();
        let mut graph = f.graph();
        let mut journal = f.journal();
        let (_, lease) = reserve_fixture(&mut admission, &mut graph, &mut journal);
        f.clock.store(110, Ordering::SeqCst);
        let (_, command) = graph.begin_fence(&lease.lease_id, 110).unwrap();
        drop(journal);
        drop(graph);
        drop(admission);
        let mut admission = f.admission();
        let mut graph = f.graph();
        let mut journal = f.journal();
        let recovered = journal
            .begin_fence(&mut admission, &mut graph, &lease.request_id)
            .unwrap();
        assert_eq!(recovered, command);
        assert!(matches!(
            journal.body.records["dispatch-1"].phase,
            LinkPhase::FencePending { .. }
        ));
    }

    #[test]
    fn graph_confirmation_before_link_commit_recovers_with_idempotent_ack_after_reopen() {
        let f = Fixture::new();
        let mut admission = f.admission();
        let mut graph = f.graph();
        let mut journal = f.journal();
        let (reservation_id, lease) = reserve_fixture(&mut admission, &mut graph, &mut journal);
        f.clock.store(110, Ordering::SeqCst);
        let command = journal
            .begin_fence(&mut admission, &mut graph, &lease.request_id)
            .unwrap();
        let ack = FenceAcknowledgement {
            node_id: command.node_id.clone(),
            accepted_token: command.required_token,
            outstanding_effects_drained: true,
        };
        assert!(graph.confirm_fence(&command, &ack).unwrap());
        drop(command);
        drop(ack);
        drop(journal);
        drop(graph);
        drop(admission);
        let mut admission = f.admission();
        let mut graph = f.graph();
        let mut journal = f.journal();
        let recovered_command = journal
            .begin_fence(&mut admission, &mut graph, &lease.request_id)
            .unwrap();
        let replayed_ack = FenceAcknowledgement {
            node_id: recovered_command.node_id.clone(),
            accepted_token: recovered_command.required_token,
            outstanding_effects_drained: true,
        };
        journal
            .confirm_stopped(
                &mut admission,
                &mut graph,
                &lease.request_id,
                &recovered_command,
                &replayed_ack,
                true,
            )
            .unwrap();
        assert_eq!(
            admission
                .snapshot()
                .unwrap()
                .reservations
                .into_iter()
                .find(|r| r.reservation_id == reservation_id)
                .unwrap()
                .state,
            ReservationState::Released
        );
    }

    #[test]
    fn graph_confirmation_crash_cut_recovers_and_releases_once() {
        let f = Fixture::new();
        let mut admission = f.admission();
        let mut graph = f.graph();
        let mut journal = f.journal();
        let (reservation_id, lease) = reserve_fixture(&mut admission, &mut graph, &mut journal);
        f.clock.store(110, Ordering::SeqCst);
        let command = journal
            .begin_fence(&mut admission, &mut graph, &lease.request_id)
            .unwrap();
        let ack = FenceAcknowledgement {
            node_id: command.node_id.clone(),
            accepted_token: command.required_token,
            outstanding_effects_drained: true,
        };
        assert!(graph.confirm_fence(&command, &ack).unwrap());
        journal
            .set_phase(
                &lease.request_id,
                LinkPhase::GraphFenced {
                    reservation_id: reservation_id.clone(),
                    lease_id: lease.lease_id.clone(),
                    command: (&command).into(),
                    acknowledgement: (&ack).into(),
                },
            )
            .unwrap();
        drop(command);
        drop(ack);
        drop(journal);
        drop(graph);
        drop(admission);
        let mut admission = f.admission();
        let mut graph = f.graph();
        let mut journal = f.journal();
        journal
            .finish_graph_fenced(&mut admission, &mut graph, &lease.request_id, true)
            .unwrap();
        let state = admission
            .snapshot()
            .unwrap()
            .reservations
            .into_iter()
            .find(|r| r.reservation_id == reservation_id)
            .unwrap()
            .state;
        assert_eq!(state, ReservationState::Released);
        assert!(journal.pending_requests().is_empty());
    }

    #[test]
    fn admission_release_crash_cut_is_idempotently_completed() {
        let f = Fixture::new();
        let mut admission = f.admission();
        let mut graph = f.graph();
        let mut journal = f.journal();
        let (reservation_id, lease) = reserve_fixture(&mut admission, &mut graph, &mut journal);
        f.clock.store(110, Ordering::SeqCst);
        let command = journal
            .begin_fence(&mut admission, &mut graph, &lease.request_id)
            .unwrap();
        let ack = FenceAcknowledgement {
            node_id: command.node_id.clone(),
            accepted_token: command.required_token,
            outstanding_effects_drained: true,
        };
        assert!(graph.confirm_fence(&command, &ack).unwrap());
        journal
            .set_phase(
                &lease.request_id,
                LinkPhase::GraphFenced {
                    reservation_id: reservation_id.clone(),
                    lease_id: lease.lease_id.clone(),
                    command: (&command).into(),
                    acknowledgement: (&ack).into(),
                },
            )
            .unwrap();
        admission
            .release(CALLER, admission.revision(), &reservation_id)
            .unwrap();
        drop(command);
        drop(ack);
        drop(journal);
        drop(graph);
        drop(admission);
        let mut admission = f.admission();
        let mut graph = f.graph();
        let mut journal = f.journal();
        journal
            .finish_graph_fenced(&mut admission, &mut graph, &lease.request_id, true)
            .unwrap();
        assert!(matches!(
            journal.body.records[&lease.request_id].phase,
            LinkPhase::Released { .. }
        ));
    }

    #[test]
    fn cleanup_and_fence_are_both_required_before_release() {
        let f = Fixture::new();
        let mut admission = f.admission();
        let mut graph = f.graph();
        let mut journal = f.journal();
        let (reservation_id, lease) = reserve_fixture(&mut admission, &mut graph, &mut journal);
        f.clock.store(110, Ordering::SeqCst);
        let command = journal
            .begin_fence(&mut admission, &mut graph, &lease.request_id)
            .unwrap();
        let ack = FenceAcknowledgement {
            node_id: command.node_id.clone(),
            accepted_token: command.required_token,
            outstanding_effects_drained: true,
        };
        assert!(matches!(
            journal.confirm_stopped(
                &mut admission,
                &mut graph,
                &lease.request_id,
                &command,
                &ack,
                false
            ),
            Err(O1CapacityLinkError::RecoveryRequired)
        ));
        assert_eq!(
            admission
                .snapshot()
                .unwrap()
                .reservations
                .iter()
                .find(|r| r.reservation_id == reservation_id)
                .unwrap()
                .state,
            ReservationState::Committed
        );
        journal
            .confirm_stopped(
                &mut admission,
                &mut graph,
                &lease.request_id,
                &command,
                &ack,
                true,
            )
            .unwrap();
        assert_eq!(
            admission
                .snapshot()
                .unwrap()
                .reservations
                .iter()
                .find(|r| r.reservation_id == reservation_id)
                .unwrap()
                .state,
            ReservationState::Released
        );
    }

    #[test]
    fn fencing_uses_admission_clock_and_rejects_clock_regression() {
        let f = Fixture::new();
        let mut admission = f.admission();
        let mut graph = f.graph();
        let mut journal = f.journal();
        let (_, lease) = reserve_fixture(&mut admission, &mut graph, &mut journal);

        f.clock.store(99, Ordering::SeqCst);
        assert!(matches!(
            journal.begin_fence(&mut admission, &mut graph, &lease.request_id),
            Err(O1CapacityLinkError::Admission(
                AdmissionError::ClockRegressed {
                    previous_ms: 100,
                    current_ms: 99
                }
            ))
        ));
        assert!(matches!(
            journal.body.records[&lease.request_id].phase,
            LinkPhase::GraphLinked { .. }
        ));

        f.clock.store(110, Ordering::SeqCst);
        let command = journal
            .begin_fence(&mut admission, &mut graph, &lease.request_id)
            .unwrap();
        assert_eq!(command.lease_id, lease.lease_id);

        f.clock.store(109, Ordering::SeqCst);
        assert!(matches!(
            journal.begin_fence(&mut admission, &mut graph, &lease.request_id),
            Err(O1CapacityLinkError::Admission(
                AdmissionError::ClockRegressed {
                    previous_ms: 110,
                    current_ms: 109
                }
            ))
        ));
        f.clock.store(110, Ordering::SeqCst);
        assert_eq!(
            journal
                .begin_fence(&mut admission, &mut graph, &lease.request_id)
                .unwrap(),
            command
        );
        assert!(graph.begin_fence(&lease.lease_id, 109).is_err());
    }

    #[test]
    fn corrupt_journal_and_second_writer_fail_closed() {
        let f = Fixture::new();
        let journal = f.journal();
        assert!(
            matches!(O1CapacityLinkJournal::open(f.link_path(), f.uid), Err(O1CapacityLinkError::Io(e)) if e.kind() == io::ErrorKind::WouldBlock)
        );
        drop(journal);
        fs::write(f.link_path(), b"{}").unwrap();
        assert!(
            matches!(O1CapacityLinkJournal::open(f.link_path(), f.uid), Err(O1CapacityLinkError::Io(e)) if e.kind() == io::ErrorKind::InvalidData)
        );
    }

    #[test]
    fn lock_and_journal_symlink_or_hardlink_are_rejected() {
        let f = Fixture::new();
        std::os::unix::fs::symlink("target", f.dir.join("links/links.lock")).unwrap();
        assert!(O1CapacityLinkJournal::open(f.link_path(), f.uid).is_err());

        let f = Fixture::new();
        fs::write(f.dir.join("links/links.lock"), b"").unwrap();
        fs::set_permissions(
            f.dir.join("links/links.lock"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        fs::hard_link(
            f.dir.join("links/links.lock"),
            f.dir.join("links/other-lock-link"),
        )
        .unwrap();
        assert!(O1CapacityLinkJournal::open(f.link_path(), f.uid).is_err());

        let f = Fixture::new();
        drop(f.journal());
        fs::hard_link(f.link_path(), f.dir.join("links/other-journal-link")).unwrap();
        assert!(O1CapacityLinkJournal::open(f.link_path(), f.uid).is_err());

        let f = Fixture::new();
        fs::write(f.dir.join("links/target"), b"{}").unwrap();
        std::os::unix::fs::symlink("target", f.link_path()).unwrap();
        assert!(O1CapacityLinkJournal::open(f.link_path(), f.uid).is_err());
    }

    #[test]
    fn journal_write_failure_after_admission_keeps_capacity_held() {
        let f = Fixture::new();
        let mut admission = f.admission();
        let mut graph = f.graph();
        let mut journal = f.journal();
        let request = request();
        let snapshot = admission.snapshot().unwrap();
        let admission_request = local_request(&request, snapshot.revision).unwrap();
        journal.body.records.insert(
            request.request_id.clone(),
            LinkRecord {
                request: request.clone(),
                admission_request,
                phase: LinkPhase::Intent,
            },
        );
        journal.persist().unwrap();
        let link_dir = f.dir.join("links");
        let moved = f.dir.join("links-moved");
        fs::rename(&link_dir, &moved).unwrap();
        assert!(matches!(
            journal.reserve(&mut admission, &mut graph, request.clone(), 500),
            Err(O1CapacityLinkError::Io(_))
        ));
        let reservation = admission
            .snapshot()
            .unwrap()
            .reservations
            .into_iter()
            .find(|r| r.request_id == request.request_id)
            .unwrap();
        assert_eq!(reservation.state, ReservationState::Committed);
        fs::rename(moved, link_dir).unwrap();
    }

    #[test]
    fn invalid_ttl_is_rejected_before_intent_is_persisted() {
        let f = Fixture::new();
        let mut admission = f.admission();
        let mut graph = f.graph();
        let mut journal = f.journal();
        let mut invalid = request();
        invalid.ttl_ms = 0;
        assert!(matches!(
            journal.reserve(&mut admission, &mut graph, invalid, 500),
            Err(O1CapacityLinkError::Conflict)
        ));
        assert!(journal.body.records.is_empty());
        let mut too_long = request();
        too_long.ttl_ms = MAX_RESOURCE_LEASE_TTL_MS + 1;
        assert!(matches!(
            journal.reserve(&mut admission, &mut graph, too_long, 500),
            Err(O1CapacityLinkError::Conflict)
        ));
        assert!(journal.body.records.is_empty());
    }

    #[test]
    fn malformed_graph_request_is_rejected_before_admission_or_link_effects() {
        let f = Fixture::new();
        let mut admission = f.admission();
        let mut graph = f.graph();
        let mut journal = f.journal();
        let mut invalid = request();
        invalid.workload_digest = "bad".into();
        assert!(matches!(
            journal.reserve(&mut admission, &mut graph, invalid, 500),
            Err(O1CapacityLinkError::Conflict)
        ));
        assert!(journal.body.records.is_empty());
        assert!(admission.snapshot().unwrap().reservations.is_empty());
        let mut invalid_id = request();
        invalid_id.request_id = "dispatch:colon".into();
        assert!(matches!(
            journal.reserve(&mut admission, &mut graph, invalid_id, 500),
            Err(O1CapacityLinkError::Conflict)
        ));
        assert!(journal.body.records.is_empty());
        assert!(admission.snapshot().unwrap().reservations.is_empty());
        assert!(graph.lease("lease-1").is_none());
        assert!(matches!(
            journal.reserve(&mut admission, &mut graph, request(), 0),
            Err(O1CapacityLinkError::Conflict)
        ));
        assert!(journal.body.records.is_empty());
        assert!(admission.snapshot().unwrap().reservations.is_empty());
    }

    #[test]
    fn concurrent_admission_revision_rebases_an_uncommitted_intent() {
        let f = Fixture::new();
        let mut admission = f.admission();
        let mut graph = f.graph();
        let mut journal = f.journal();
        let request = request();
        let original = local_request(&request, admission.revision()).unwrap();
        journal.body.records.insert(
            request.request_id.clone(),
            LinkRecord {
                request: request.clone(),
                admission_request: original,
                phase: LinkPhase::Intent,
            },
        );
        journal.persist().unwrap();
        let dimensions = [
            ResourceDimension::CpuMillis,
            ResourceDimension::MemoryBytes,
            ResourceDimension::ProcessCount,
            ResourceDimension::StorageBytes,
        ];
        let observations = dimensions
            .into_iter()
            .map(|d| {
                (
                    d,
                    CapacityObservation::Known(match d {
                        ResourceDimension::CpuMillis => 1000,
                        ResourceDimension::MemoryBytes | ResourceDimension::StorageBytes => {
                            1_000_000
                        }
                        ResourceDimension::ProcessCount => 100,
                    }),
                )
            })
            .collect();
        admission
            .update_observations(admission.revision(), observations)
            .unwrap();
        let (_, lease) = journal
            .reserve(&mut admission, &mut graph, request, 500)
            .unwrap();
        assert_eq!(lease.request_id, "dispatch-1");
        let linked = &journal.body.records["dispatch-1"];
        assert_eq!(linked.admission_request.expected_revision, 2);
        assert!(matches!(linked.phase, LinkPhase::GraphLinked { .. }));
    }
}
