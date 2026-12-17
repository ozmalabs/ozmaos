//! Provider-independent model for multi-node resource observations and leases.
//!
//! This is a deterministic safety model, not a mesh authority or a fencing
//! backend. Capacity is a per-node hard budget; live workload usage and
//! placement reservations are represented separately. A lease keeps its
//! reservation until a matching backend fence acknowledgement confirms both a
//! newer token and effect drain. The model cannot prove that a real backend
//! enforces those tokens.

use super::placement_model::{rank_candidates, NodeCapacity, ResourceVector};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_LEASE_TTL_MS: u64 = 300_000;
const MAX_RESOURCE_LEASES: usize = 4096;
const JOURNAL_VERSION: u32 = 4;
const MAX_JOURNAL_BYTES: u64 = 16 * 1024 * 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceBudgetObservation {
    pub node_id: String,
    /// Capacity ceiling, not unreserved free capacity.
    pub budget: ResourceVector,
    /// Monotonic receive time in the graph's current boot epoch.
    pub observed_at_ms: u64,
    /// Verified source age at receipt. `None` means `observed_at_ms` itself is
    /// the observation time, as used by deterministic model fixtures.
    #[serde(default)]
    pub age_ms_at_receipt: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLeaseRequest {
    pub request_id: String,
    pub owner: String,
    pub workload_digest: String,
    pub policy_digest: String,
    pub issuer: String,
    pub claim: ResourceVector,
    pub permitted_operations: BTreeSet<String>,
    pub ttl_ms: u64,
}

/// Host-owned durable renewal CAS. `expected_lease_epoch`, expiry, and OS
/// fencing token are independent checks; renewal advances only lease epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLeaseRenewalRequest {
    pub lease_id: String,
    pub owner: String,
    pub expected_lease_epoch: u64,
    pub expected_fencing_token: u64,
    pub expected_expires_at_ms: u64,
    pub ttl_ms: u64,
}

/// Host-local evidence that a fenced and drained workload's cgroup charge
/// decreased. This is a measured cgroup delta, not proof that every shared
/// page was freed and never an admission-capacity grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedMemoryReclamationReceipt {
    pub lease_id: String,
    pub lease_epoch: u64,
    pub fencing_token: u64,
    pub workload_id: String,
    pub cgroup_dev: u64,
    pub cgroup_ino: u64,
    pub boot_epoch: String,
    pub before_boottime_ns: u64,
    pub before_bytes: u64,
    pub before_populated: bool,
    pub after_boottime_ns: u64,
    pub after_bytes: u64,
    pub after_populated: bool,
    pub reclaimed_bytes: u64,
}

impl RetainedMemoryReclamationReceipt {
    /// Bind two validated host samples to a lease and workload. This accepts
    /// only an observed charge reduction for the same drained cgroup
    /// incarnation and boot epoch.
    pub fn from_cgroup_samples(
        lease: &ResourceLease,
        workload_id: impl Into<String>,
        before: &crate::cgroup_v2::MemorySample,
        after: &crate::cgroup_v2::MemorySample,
    ) -> Result<Self, ResourceLeaseError> {
        let workload_id = workload_id.into();
        let crate::cgroup_v2::ReclamationMeasurement::Reduced { bytes } = before
            .compare_drained(after)
            .map_err(|_| ResourceLeaseError::InvalidReclamationReceipt)?
        else {
            return Err(ResourceLeaseError::InvalidReclamationReceipt);
        };
        if !before.populated
            || before.cgroup_dev == 0
            || before.cgroup_ino == 0
            || !valid_id(&workload_id)
        {
            return Err(ResourceLeaseError::InvalidReclamationReceipt);
        }
        Ok(Self {
            lease_id: lease.lease_id.clone(),
            lease_epoch: lease.lease_epoch,
            fencing_token: match &lease.phase {
                LeasePhase::Released { fenced_at_token } => *fenced_at_token,
                _ => return Err(ResourceLeaseError::InvalidReclamationReceipt),
            },
            workload_id,
            cgroup_dev: before.cgroup_dev,
            cgroup_ino: before.cgroup_ino,
            boot_epoch: before.boot_id.clone(),
            before_boottime_ns: before.boottime_ns,
            before_bytes: before.current_bytes,
            before_populated: before.populated,
            after_boottime_ns: after.boottime_ns,
            after_bytes: after.current_bytes,
            after_populated: after.populated,
            reclaimed_bytes: bytes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeasePhase {
    Active,
    Fencing { required_token: u64 },
    Released { fenced_at_token: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLease {
    pub lease_id: String,
    pub request_id: String,
    pub owner: String,
    pub workload_digest: String,
    pub policy_digest: String,
    pub issuer: String,
    pub node_id: String,
    pub claim: ResourceVector,
    pub permitted_operations: BTreeSet<String>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub fencing_token: u64,
    /// Host renewal epoch; distinct from both SDK service lease epochs and
    /// the OS fencing token.
    pub lease_epoch: u64,
    /// Linux boot ID for the monotonic deadlines in this lease. Old-boot
    /// leases remain held but cannot authorize in the current graph epoch.
    #[serde(default)]
    pub boot_epoch: Option<String>,
    pub phase: LeasePhase,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LastRenewal {
    request: ResourceLeaseRenewalRequest,
    result_lease_epoch: u64,
    result_expires_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FenceCommand {
    pub lease_id: String,
    pub node_id: String,
    pub previous_token: u64,
    pub required_token: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FenceAcknowledgement {
    pub node_id: String,
    pub accepted_token: u64,
    pub outstanding_effects_drained: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceLeaseError {
    InvalidRequest,
    InvalidObservation,
    ObservationSequenceRollback,
    ClockRegression,
    RequestIdReused,
    TargetNodeMismatch,
    NoEligibleNode,
    LeaseCapacity,
    LeaseNotFound,
    RenewalConflict,
    InvalidReclamationReceipt,
    FenceTokenExhausted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestReceipt {
    request: ResourceLeaseRequest,
    lease_id: String,
}

/// Bounded in-memory resource-graph and lease model for conformance fixtures.
/// It has one modeled issuer and no persistence, signatures, remote authority,
/// backend I/O, or distributed fencing guarantees.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceGraphLeaseModel {
    nodes: BTreeMap<String, ResourceBudgetObservation>,
    #[serde(default)]
    observation_sequences: BTreeMap<String, u64>,
    leases: BTreeMap<String, ResourceLease>,
    requests: BTreeMap<String, RequestReceipt>,
    #[serde(default)]
    last_renewals: BTreeMap<String, LastRenewal>,
    #[serde(default)]
    reclamation_receipts: BTreeMap<String, RetainedMemoryReclamationReceipt>,
    next_lease_id: u64,
    next_fencing_token: u64,
    max_leases: usize,
    last_now_ms: u64,
    #[serde(default)]
    boot_epoch: Option<String>,
}

impl ResourceGraphLeaseModel {
    pub fn new(max_leases: usize) -> Result<Self, ResourceLeaseError> {
        if max_leases == 0 || max_leases > MAX_RESOURCE_LEASES {
            return Err(ResourceLeaseError::InvalidRequest);
        }
        Ok(Self {
            nodes: BTreeMap::new(),
            observation_sequences: BTreeMap::new(),
            leases: BTreeMap::new(),
            requests: BTreeMap::new(),
            last_renewals: BTreeMap::new(),
            reclamation_receipts: BTreeMap::new(),
            next_lease_id: 1,
            next_fencing_token: 1,
            max_leases,
            last_now_ms: 0,
            boot_epoch: None,
        })
    }

    /// Publish one model observation. Regressing timestamps and invalid
    /// capacity never replace a previously accepted observation.
    pub fn observe_node(
        &mut self,
        observation: ResourceBudgetObservation,
    ) -> Result<(), ResourceLeaseError> {
        if !valid_id(&observation.node_id) || !valid_vector(observation.budget) {
            return Err(ResourceLeaseError::InvalidObservation);
        }
        if self
            .nodes
            .get(&observation.node_id)
            .is_some_and(|old| observation.observed_at_ms < old.observed_at_ms)
        {
            return Err(ResourceLeaseError::ClockRegression);
        }
        self.nodes.insert(observation.node_id.clone(), observation);
        Ok(())
    }

    /// Commit a signed-source sequence and observation as one model mutation.
    /// The caller must verify signer, membership, scope, and freshness first.
    pub fn observe_node_sequence(
        &mut self,
        observation: ResourceBudgetObservation,
        sequence: u64,
    ) -> Result<(), ResourceLeaseError> {
        if sequence == 0
            || self
                .observation_sequences
                .get(&observation.node_id)
                .is_some_and(|previous| sequence <= *previous)
        {
            return Err(ResourceLeaseError::ObservationSequenceRollback);
        }
        if !self
            .observation_sequences
            .contains_key(&observation.node_id)
            && self.observation_sequences.len() >= MAX_RESOURCE_LEASES
        {
            return Err(ResourceLeaseError::LeaseCapacity);
        }
        let node_id = observation.node_id.clone();
        self.observe_node(observation)?;
        self.observation_sequences.insert(node_id, sequence);
        Ok(())
    }

    pub fn observation_sequence(&self, node_id: &str) -> Option<u64> {
        self.observation_sequences.get(node_id).copied()
    }

    /// Rank fresh nodes after subtracting every unreleased reservation, then
    /// atomically grant a lease in the single-threaded model. Exact retries
    /// return the original lease; reusing a request ID for another body fails.
    pub fn grant(
        &mut self,
        request: ResourceLeaseRequest,
        now_ms: u64,
        max_observation_age_ms: u64,
    ) -> Result<ResourceLease, ResourceLeaseError> {
        self.grant_for_node(request, None, now_ms, max_observation_age_ms)
    }

    /// Grant only on `target_node`. This is used by a local process adapter so
    /// placement cannot reserve another node and then start work locally.
    pub fn grant_on_node(
        &mut self,
        request: ResourceLeaseRequest,
        target_node: &str,
        now_ms: u64,
        max_observation_age_ms: u64,
    ) -> Result<ResourceLease, ResourceLeaseError> {
        if !valid_id(target_node) {
            return Err(ResourceLeaseError::InvalidRequest);
        }
        self.grant_for_node(request, Some(target_node), now_ms, max_observation_age_ms)
    }

    fn grant_for_node(
        &mut self,
        request: ResourceLeaseRequest,
        target_node: Option<&str>,
        now_ms: u64,
        max_observation_age_ms: u64,
    ) -> Result<ResourceLease, ResourceLeaseError> {
        self.advance_clock(now_ms)?;
        validate_request(&request, max_observation_age_ms)?;
        if let Some(receipt) = self.requests.get(&request.request_id) {
            if receipt.request != request {
                return Err(ResourceLeaseError::RequestIdReused);
            }
            let lease = self
                .leases
                .get(&receipt.lease_id)
                .cloned()
                .ok_or(ResourceLeaseError::LeaseNotFound)?;
            if target_node.is_some_and(|target| lease.node_id != target) {
                return Err(ResourceLeaseError::TargetNodeMismatch);
            }
            return Ok(lease);
        }
        if self.leases.len() >= self.max_leases {
            return Err(ResourceLeaseError::LeaseCapacity);
        }
        let candidates = self
            .nodes
            .values()
            .filter_map(|node| {
                let elapsed = now_ms.checked_sub(node.observed_at_ms)?;
                let age_at_receipt = node.age_ms_at_receipt.unwrap_or(0);
                if age_at_receipt.checked_add(elapsed)? > max_observation_age_ms {
                    return None;
                }
                Some(NodeCapacity {
                    node_id: node.node_id.clone(),
                    available: subtract_reservations(
                        node,
                        self.leases
                            .values()
                            .filter(|lease| lease.node_id == node.node_id),
                    ),
                    // Exact age was checked above, including when it exceeds
                    // the current boot's uptime.
                    observed_at_ms: now_ms,
                })
            })
            .collect::<Vec<_>>();
        let decision = rank_candidates(&candidates, request.claim, now_ms, max_observation_age_ms)
            .map_err(|_| ResourceLeaseError::InvalidRequest)?;
        let node_id = decision
            .ranked
            .iter()
            .find(|candidate| target_node.is_none_or(|target| candidate.node_id == target))
            .map(|candidate| candidate.node_id.clone())
            .ok_or(ResourceLeaseError::NoEligibleNode)?;
        let expires_at_ms = now_ms
            .checked_add(request.ttl_ms)
            .ok_or(ResourceLeaseError::InvalidRequest)?;
        let lease_sequence = self.next_lease_id;
        self.next_lease_id = lease_sequence
            .checked_add(1)
            .ok_or(ResourceLeaseError::LeaseCapacity)?;
        let token = self.next_fencing_token;
        self.next_fencing_token = token
            .checked_add(1)
            .ok_or(ResourceLeaseError::FenceTokenExhausted)?;
        let lease_id = format!("lease-{lease_sequence}");
        let lease = ResourceLease {
            lease_id: lease_id.clone(),
            request_id: request.request_id.clone(),
            owner: request.owner.clone(),
            workload_digest: request.workload_digest.clone(),
            policy_digest: request.policy_digest.clone(),
            issuer: request.issuer.clone(),
            node_id,
            claim: request.claim,
            permitted_operations: request.permitted_operations.clone(),
            issued_at_ms: now_ms,
            expires_at_ms,
            fencing_token: token,
            lease_epoch: 1,
            boot_epoch: self.boot_epoch.clone(),
            phase: LeasePhase::Active,
        };
        self.leases.insert(lease_id.clone(), lease.clone());
        self.requests.insert(
            request.request_id.clone(),
            RequestReceipt { request, lease_id },
        );
        Ok(lease)
    }

    /// Durably extend one active host lease using an exact compare-and-swap.
    /// A replay of the latest renewal returns its committed state; stale epochs
    /// never extend expiry again. Renewal does not change the OS fencing token.
    pub fn renew(
        &mut self,
        request: ResourceLeaseRenewalRequest,
        now_ms: u64,
    ) -> Result<ResourceLease, ResourceLeaseError> {
        self.advance_clock(now_ms)?;
        if !valid_id(&request.lease_id)
            || !valid_id(&request.owner)
            || request.expected_lease_epoch == 0
            || request.expected_fencing_token == 0
            || request.expected_expires_at_ms == 0
            || request.ttl_ms == 0
            || request.ttl_ms > MAX_LEASE_TTL_MS
        {
            return Err(ResourceLeaseError::InvalidRequest);
        }

        let lease = self
            .leases
            .get(&request.lease_id)
            .cloned()
            .ok_or(ResourceLeaseError::LeaseNotFound)?;
        if lease.lease_epoch == request.expected_lease_epoch.saturating_add(1) {
            if self.last_renewals.get(&lease.lease_id).is_some_and(|last| {
                last.request == request
                    && last.result_lease_epoch == lease.lease_epoch
                    && last.result_expires_at_ms == lease.expires_at_ms
            }) {
                return Ok(lease);
            }
            return Err(ResourceLeaseError::RequestIdReused);
        }
        if !matches!(lease.phase, LeasePhase::Active)
            || now_ms >= lease.expires_at_ms
            || lease.owner != request.owner
            || lease.lease_epoch != request.expected_lease_epoch
            || lease.boot_epoch != self.boot_epoch
            || lease.fencing_token != request.expected_fencing_token
            || lease.expires_at_ms != request.expected_expires_at_ms
        {
            return Err(ResourceLeaseError::RenewalConflict);
        }
        let expires_at_ms = now_ms
            .checked_add(request.ttl_ms)
            .filter(|expires| *expires > lease.expires_at_ms)
            .ok_or(ResourceLeaseError::InvalidRequest)?;
        let next_epoch = lease
            .lease_epoch
            .checked_add(1)
            .ok_or(ResourceLeaseError::LeaseCapacity)?;
        let updated = self
            .leases
            .get_mut(&request.lease_id)
            .expect("lease cloned from map");
        updated.lease_epoch = next_epoch;
        updated.expires_at_ms = expires_at_ms;
        let result = updated.clone();
        self.last_renewals.insert(
            request.lease_id.clone(),
            LastRenewal {
                request,
                result_lease_epoch: next_epoch,
                result_expires_at_ms: expires_at_ms,
            },
        );
        Ok(result)
    }

    /// Expiry denies new authorization but does not release capacity. The
    /// caller must issue a fence and obtain a matching drain acknowledgement.
    pub fn authorize(
        &self,
        lease_id: &str,
        node_id: &str,
        lease_epoch: u64,
        fencing_token: u64,
        operation: &str,
        now_ms: u64,
    ) -> bool {
        now_ms >= self.last_now_ms
            && self.leases.get(lease_id).is_some_and(|lease| {
                matches!(lease.phase, LeasePhase::Active)
                    && now_ms >= lease.issued_at_ms
                    && now_ms < lease.expires_at_ms
                    && lease.node_id == node_id
                    && lease.boot_epoch == self.boot_epoch
                    && lease.lease_epoch == lease_epoch
                    && lease.fencing_token == fencing_token
                    && lease.permitted_operations.contains(operation)
            })
    }

    /// Begin explicit revocation or fencing after lease expiry. Repeated calls
    /// return the same command; uncertainty keeps the reservation held.
    pub fn begin_fence(
        &mut self,
        lease_id: &str,
        now_ms: u64,
    ) -> Result<FenceCommand, ResourceLeaseError> {
        self.advance_clock(now_ms)?;
        let existing = self
            .leases
            .get(lease_id)
            .cloned()
            .ok_or(ResourceLeaseError::LeaseNotFound)?;
        if let LeasePhase::Fencing { required_token } = existing.phase {
            return Ok(FenceCommand {
                lease_id: existing.lease_id,
                node_id: existing.node_id,
                previous_token: existing.fencing_token,
                required_token,
            });
        }
        if let LeasePhase::Released { fenced_at_token } = existing.phase {
            return Ok(FenceCommand {
                lease_id: existing.lease_id,
                node_id: existing.node_id,
                previous_token: existing.fencing_token,
                required_token: fenced_at_token,
            });
        }
        let required_token = self.next_fencing_token;
        self.next_fencing_token = required_token
            .checked_add(1)
            .ok_or(ResourceLeaseError::FenceTokenExhausted)?;
        let lease = self.leases.get_mut(lease_id).expect("lease checked above");
        lease.phase = LeasePhase::Fencing { required_token };
        Ok(FenceCommand {
            lease_id: lease.lease_id.clone(),
            node_id: lease.node_id.clone(),
            previous_token: lease.fencing_token,
            required_token,
        })
    }

    /// Release a held reservation only after the exact node acknowledges a
    /// strictly newer token and says outstanding effects are drained.
    pub fn confirm_fence(
        &mut self,
        command: &FenceCommand,
        acknowledgement: &FenceAcknowledgement,
    ) -> Result<bool, ResourceLeaseError> {
        let lease = self
            .leases
            .get_mut(&command.lease_id)
            .ok_or(ResourceLeaseError::LeaseNotFound)?;
        if lease.node_id != command.node_id
            || lease.fencing_token != command.previous_token
            || acknowledgement.node_id != command.node_id
        {
            return Ok(false);
        }
        let required_token = match lease.phase {
            LeasePhase::Fencing { required_token } if required_token == command.required_token => {
                required_token
            }
            LeasePhase::Released { fenced_at_token } => {
                // Preserve retry idempotency while still validating the supplied
                // acknowledgement. A stale or undrained duplicate must not be
                // reported as a successful acknowledgement merely because some
                // earlier call released the lease.
                if acknowledgement.accepted_token < fenced_at_token
                    || acknowledgement.accepted_token < command.required_token
                    || acknowledgement.accepted_token <= lease.fencing_token
                    || !acknowledgement.outstanding_effects_drained
                {
                    return Ok(false);
                }
                return Ok(true);
            }
            LeasePhase::Active | LeasePhase::Fencing { .. } => return Ok(false),
        };
        if acknowledgement.accepted_token < required_token
            || acknowledgement.accepted_token <= lease.fencing_token
            || !acknowledgement.outstanding_effects_drained
        {
            return Ok(false);
        }
        let next_fencing_token = acknowledgement
            .accepted_token
            .checked_add(1)
            .ok_or(ResourceLeaseError::FenceTokenExhausted)?;
        lease.phase = LeasePhase::Released {
            fenced_at_token: acknowledgement.accepted_token,
        };
        self.next_fencing_token = self.next_fencing_token.max(next_fencing_token);
        Ok(true)
    }

    pub fn lease(&self, lease_id: &str) -> Option<&ResourceLease> {
        self.leases.get(lease_id)
    }

    pub fn reclamation_receipt(&self, lease_id: &str) -> Option<&RetainedMemoryReclamationReceipt> {
        self.reclamation_receipts.get(lease_id)
    }

    /// Attach one exact post-drain cgroup measurement to a released lease.
    /// Exact retries are idempotent; changed or stale evidence is rejected.
    pub fn record_reclamation_receipt(
        &mut self,
        receipt: RetainedMemoryReclamationReceipt,
    ) -> Result<(), ResourceLeaseError> {
        let Some(lease) = self.leases.get(&receipt.lease_id) else {
            return Err(ResourceLeaseError::InvalidReclamationReceipt);
        };
        let LeasePhase::Released { fenced_at_token } = &lease.phase else {
            return Err(ResourceLeaseError::InvalidReclamationReceipt);
        };
        if self.reclamation_receipts.get(&receipt.lease_id) == Some(&receipt) {
            return Ok(());
        }
        if self.reclamation_receipts.contains_key(&receipt.lease_id)
            || receipt.lease_epoch != lease.lease_epoch
            || receipt.fencing_token != *fenced_at_token
            || !valid_id(&receipt.workload_id)
            || receipt.cgroup_dev == 0
            || receipt.cgroup_ino == 0
            || self.boot_epoch.as_deref() != Some(receipt.boot_epoch.as_str())
            || receipt.before_boottime_ns == 0
            || receipt.after_boottime_ns <= receipt.before_boottime_ns
            || !receipt.before_populated
            || receipt.after_populated
            || receipt.before_bytes <= receipt.after_bytes
            || receipt.reclaimed_bytes != receipt.before_bytes - receipt.after_bytes
        {
            return Err(ResourceLeaseError::InvalidReclamationReceipt);
        }
        self.reclamation_receipts
            .insert(receipt.lease_id.clone(), receipt);
        Ok(())
    }

    pub fn held_capacity(&self, node_id: &str) -> Option<ResourceVector> {
        let observation = self.nodes.get(node_id)?;
        Some(subtract_reservations(
            observation,
            self.leases
                .values()
                .filter(|lease| lease.node_id == node_id),
        ))
    }

    fn advance_clock(&mut self, now_ms: u64) -> Result<(), ResourceLeaseError> {
        if now_ms < self.last_now_ms {
            return Err(ResourceLeaseError::ClockRegression);
        }
        self.last_now_ms = now_ms;
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedResourceGraph {
    version: u32,
    sha256: String,
    model: ResourceGraphLeaseModel,
}

#[derive(Debug)]
pub enum ResourceGraphJournalError {
    Io(io::Error),
    Model(ResourceLeaseError),
    Corrupt,
    Unsafe,
    ConfigurationMismatch,
    BootEpochRequired,
    StateUnavailable,
}

impl std::fmt::Display for ResourceGraphJournalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "resource graph journal I/O failed: {error}"),
            Self::Model(error) => write!(f, "resource graph operation rejected: {error:?}"),
            Self::Corrupt => write!(f, "resource graph journal is corrupt"),
            Self::Unsafe => write!(f, "resource graph journal ownership or mode is unsafe"),
            Self::ConfigurationMismatch => {
                write!(
                    f,
                    "resource graph journal lease bound differs from configuration"
                )
            }
            Self::BootEpochRequired => write!(f, "resource graph requires a current boot epoch"),
            Self::StateUnavailable => write!(f, "resource graph journal durability is uncertain"),
        }
    }
}

impl std::error::Error for ResourceGraphJournalError {}
impl From<io::Error> for ResourceGraphJournalError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Single-writer crash-durable wrapper for the deterministic resource graph
/// model. Its checksum detects accidental or uncoordinated file edits; it is
/// not a keyed MAC and does not authenticate the local file owner.
pub struct DurableResourceGraphLeaseModel {
    path: PathBuf,
    owner_uid: u32,
    model: ResourceGraphLeaseModel,
    poisoned: bool,
    _lock: File,
}

impl DurableResourceGraphLeaseModel {
    /// Open using the host's Linux boot ID and CLOCK_BOOTTIME sample.
    pub fn open_on_kernel_boot(
        path: impl Into<PathBuf>,
        owner_uid: u32,
        max_leases: usize,
    ) -> Result<Self, ResourceGraphJournalError> {
        use crate::o1_control_grants::O1ControlClock;
        let clock = crate::o1_control_grants::KernelO1ControlClock;
        let boot_epoch = clock.boot_epoch()?;
        let now_ms = clock.now_ms()?;
        if clock.boot_epoch()? != boot_epoch {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "host boot epoch changed while sampling graph clock",
            )
            .into());
        }
        Self::open_for_boot(path, owner_uid, max_leases, boot_epoch, now_ms)
    }

    pub fn open(
        path: impl Into<PathBuf>,
        owner_uid: u32,
        max_leases: usize,
    ) -> Result<Self, ResourceGraphJournalError> {
        Self::open_inner(path.into(), owner_uid, max_leases, None)
    }

    /// Open the graph in a kernel boot-time domain. A changed boot ID retires
    /// all prior capacity observations but retains sequence high-water marks
    /// and every lease reservation. Prior-boot leases remain held and cannot
    /// authorize in the new boot epoch.
    pub fn open_for_boot(
        path: impl Into<PathBuf>,
        owner_uid: u32,
        max_leases: usize,
        boot_epoch: String,
        now_ms: u64,
    ) -> Result<Self, ResourceGraphJournalError> {
        if !valid_boot_epoch(&boot_epoch) {
            return Err(ResourceGraphJournalError::Corrupt);
        }
        Self::open_inner(
            path.into(),
            owner_uid,
            max_leases,
            Some((boot_epoch, now_ms)),
        )
    }

    fn open_inner(
        path: PathBuf,
        owner_uid: u32,
        max_leases: usize,
        boot: Option<(String, u64)>,
    ) -> Result<Self, ResourceGraphJournalError> {
        validate_graph_parent(&path, owner_uid)?;
        let lock = open_graph_lock(&path.with_extension("resource-graph.lock"), owner_uid)?;
        let existed = path.exists();
        let mut model = match read_graph_model(&path, owner_uid)? {
            Some(model) if model.max_leases == max_leases => model,
            Some(_) => return Err(ResourceGraphJournalError::ConfigurationMismatch),
            None => ResourceGraphLeaseModel::new(max_leases)
                .map_err(ResourceGraphJournalError::Model)?,
        };
        let mut persist_transition = !existed;
        match boot {
            Some((boot_epoch, now_ms)) => {
                if model.boot_epoch.as_deref() != Some(boot_epoch.as_str()) {
                    model.nodes.clear();
                    model.boot_epoch = Some(boot_epoch);
                    model.last_now_ms = now_ms;
                    persist_transition = true;
                } else if now_ms < model.last_now_ms {
                    return Err(ResourceGraphJournalError::Model(
                        ResourceLeaseError::ClockRegression,
                    ));
                }
            }
            None if model.boot_epoch.is_some() => {
                return Err(ResourceGraphJournalError::BootEpochRequired);
            }
            None => {}
        }
        validate_graph_model(&model)?;
        let journal = Self {
            path,
            owner_uid,
            model,
            poisoned: false,
            _lock: lock,
        };
        if persist_transition {
            journal.persist(&journal.model)?;
        }
        Ok(journal)
    }

    pub fn observe_node(
        &mut self,
        observation: ResourceBudgetObservation,
    ) -> Result<(), ResourceGraphJournalError> {
        let mut candidate = self.model.clone();
        let result = candidate.observe_node(observation);
        self.commit(candidate, result)
    }

    pub fn observe_node_sequence(
        &mut self,
        observation: ResourceBudgetObservation,
        sequence: u64,
    ) -> Result<(), ResourceGraphJournalError> {
        let mut candidate = self.model.clone();
        let result = candidate.observe_node_sequence(observation, sequence);
        self.commit(candidate, result)
    }

    pub fn observation_sequence(&self, node_id: &str) -> Option<u64> {
        (!self.poisoned)
            .then(|| self.model.observation_sequence(node_id))
            .flatten()
    }

    pub fn grant(
        &mut self,
        request: ResourceLeaseRequest,
        now_ms: u64,
        max_observation_age_ms: u64,
    ) -> Result<ResourceLease, ResourceGraphJournalError> {
        self.grant_for_node(request, None, now_ms, max_observation_age_ms)
    }

    pub fn grant_on_node(
        &mut self,
        request: ResourceLeaseRequest,
        target_node: &str,
        now_ms: u64,
        max_observation_age_ms: u64,
    ) -> Result<ResourceLease, ResourceGraphJournalError> {
        self.grant_for_node(request, Some(target_node), now_ms, max_observation_age_ms)
    }

    pub fn renew(
        &mut self,
        request: ResourceLeaseRenewalRequest,
        now_ms: u64,
    ) -> Result<ResourceLease, ResourceGraphJournalError> {
        let mut candidate = self.model.clone();
        let result = candidate.renew(request, now_ms);
        self.commit(candidate, result)
    }

    pub fn record_reclamation_receipt(
        &mut self,
        receipt: RetainedMemoryReclamationReceipt,
    ) -> Result<(), ResourceGraphJournalError> {
        let mut candidate = self.model.clone();
        let result = candidate.record_reclamation_receipt(receipt);
        self.commit(candidate, result)
    }

    fn grant_for_node(
        &mut self,
        request: ResourceLeaseRequest,
        target_node: Option<&str>,
        now_ms: u64,
        max_observation_age_ms: u64,
    ) -> Result<ResourceLease, ResourceGraphJournalError> {
        let mut candidate = self.model.clone();
        let result = match target_node {
            Some(target) => {
                candidate.grant_on_node(request, target, now_ms, max_observation_age_ms)
            }
            None => candidate.grant(request, now_ms, max_observation_age_ms),
        };
        self.commit(candidate, result)
    }

    pub fn begin_fence(
        &mut self,
        lease_id: &str,
        now_ms: u64,
    ) -> Result<FenceCommand, ResourceGraphJournalError> {
        let mut candidate = self.model.clone();
        let result = candidate.begin_fence(lease_id, now_ms);
        self.commit(candidate, result)
    }

    pub fn confirm_fence(
        &mut self,
        command: &FenceCommand,
        acknowledgement: &FenceAcknowledgement,
    ) -> Result<bool, ResourceGraphJournalError> {
        let mut candidate = self.model.clone();
        let result = candidate.confirm_fence(command, acknowledgement);
        self.commit(candidate, result)
    }

    pub fn authorize(
        &self,
        lease_id: &str,
        node_id: &str,
        lease_epoch: u64,
        fencing_token: u64,
        operation: &str,
        now_ms: u64,
    ) -> bool {
        !self.poisoned
            && self.model.authorize(
                lease_id,
                node_id,
                lease_epoch,
                fencing_token,
                operation,
                now_ms,
            )
    }

    pub fn lease(&self, lease_id: &str) -> Option<&ResourceLease> {
        (!self.poisoned)
            .then(|| self.model.lease(lease_id))
            .flatten()
    }

    /// Old-boot leases remain held for explicit fencing, but must not be
    /// returned as current authority after the host boot domain changes.
    pub fn lease_boot_epoch_matches(&self, lease_id: &str) -> bool {
        !self.poisoned
            && self.model.leases.get(lease_id).is_some_and(|lease| {
                lease.boot_epoch.as_deref() == self.model.boot_epoch.as_deref()
            })
    }

    pub fn reclamation_receipt(&self, lease_id: &str) -> Option<&RetainedMemoryReclamationReceipt> {
        (!self.poisoned)
            .then(|| self.model.reclamation_receipt(lease_id))
            .flatten()
    }

    pub fn held_capacity(&self, node_id: &str) -> Option<ResourceVector> {
        (!self.poisoned)
            .then(|| self.model.held_capacity(node_id))
            .flatten()
    }

    pub fn last_now_ms(&self) -> Option<u64> {
        (!self.poisoned).then_some(self.model.last_now_ms)
    }

    fn commit<T>(
        &mut self,
        candidate: ResourceGraphLeaseModel,
        result: Result<T, ResourceLeaseError>,
    ) -> Result<T, ResourceGraphJournalError> {
        if self.poisoned {
            return Err(ResourceGraphJournalError::StateUnavailable);
        }
        if candidate != self.model {
            if let Err(error) = self.persist(&candidate) {
                self.poisoned = true;
                return Err(error);
            }
            self.model = candidate;
        }
        result.map_err(ResourceGraphJournalError::Model)
    }

    fn persist(&self, model: &ResourceGraphLeaseModel) -> Result<(), ResourceGraphJournalError> {
        validate_graph_parent(&self.path, self.owner_uid)?;
        validate_graph_model(model)?;
        let model_bytes =
            serde_json::to_vec(model).map_err(|_| ResourceGraphJournalError::Corrupt)?;
        let state = PersistedResourceGraph {
            version: JOURNAL_VERSION,
            sha256: sha256_hex(&model_bytes),
            model: model.clone(),
        };
        let bytes = serde_json::to_vec(&state).map_err(|_| ResourceGraphJournalError::Corrupt)?;
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(ResourceGraphJournalError::Corrupt);
        }
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let mut temp = self.path.as_os_str().to_os_string();
        temp.push(format!(".tmp-{}-{sequence}", std::process::id()));
        let temp_path = PathBuf::from(temp);
        let mut options = OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let result = (|| -> io::Result<()> {
            let mut file = options.open(&temp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temp_path, &self.path)?;
            File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp_path);
        }
        result.map_err(ResourceGraphJournalError::Io)
    }
}

fn validate_graph_parent(path: &Path, owner_uid: u32) -> Result<(), ResourceGraphJournalError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let metadata = fs::symlink_metadata(parent)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
        || metadata.mode() & 0o300 != 0o300
    {
        return Err(ResourceGraphJournalError::Unsafe);
    }
    Ok(())
}

fn open_graph_lock(path: &Path, owner_uid: u32) -> Result<File, ResourceGraphJournalError> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != owner_uid || metadata.mode() & 0o077 != 0 {
        return Err(ResourceGraphJournalError::Unsafe);
    }
    // SAFETY: `file` owns a live descriptor for the duration of flock.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
            return Err(ResourceGraphJournalError::Io(io::Error::new(
                io::ErrorKind::AddrInUse,
                "another resource graph writer is active",
            )));
        }
        return Err(error.into());
    }
    Ok(file)
}

fn read_graph_model(
    path: &Path,
    owner_uid: u32,
) -> Result<Option<ResourceGraphLeaseModel>, ResourceGraphJournalError> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
        || metadata.len() > MAX_JOURNAL_BYTES
    {
        return Err(ResourceGraphJournalError::Unsafe);
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_JOURNAL_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_JOURNAL_BYTES {
        return Err(ResourceGraphJournalError::Corrupt);
    }
    let state: PersistedResourceGraph =
        serde_json::from_slice(&bytes).map_err(|_| ResourceGraphJournalError::Corrupt)?;
    if state.version != JOURNAL_VERSION {
        return Err(ResourceGraphJournalError::Corrupt);
    }
    let model_bytes =
        serde_json::to_vec(&state.model).map_err(|_| ResourceGraphJournalError::Corrupt)?;
    if state.sha256 != sha256_hex(&model_bytes) {
        return Err(ResourceGraphJournalError::Corrupt);
    }
    validate_graph_model(&state.model)?;
    Ok(Some(state.model))
}

fn validate_graph_model(model: &ResourceGraphLeaseModel) -> Result<(), ResourceGraphJournalError> {
    if model.max_leases == 0
        || model.max_leases > MAX_RESOURCE_LEASES
        || model.leases.len() > model.max_leases
        || model.leases.len() != model.requests.len()
        || model.nodes.len() > MAX_RESOURCE_LEASES
        || model.observation_sequences.len() > MAX_RESOURCE_LEASES
        || model.reclamation_receipts.len() > model.leases.len()
        || model
            .reclamation_receipts
            .keys()
            .any(|lease_id| !model.leases.contains_key(lease_id))
        || model
            .boot_epoch
            .as_deref()
            .is_some_and(|epoch| !valid_boot_epoch(epoch))
        || model.requests.len() > MAX_RESOURCE_LEASES
        || model.last_renewals.len() > model.leases.len()
        || model
            .last_renewals
            .keys()
            .any(|lease_id| !model.leases.contains_key(lease_id))
        || model.next_lease_id == 0
        || model.next_fencing_token == 0
    {
        return Err(ResourceGraphJournalError::Corrupt);
    }
    for (node_id, node) in &model.nodes {
        if node_id != &node.node_id || !valid_id(node_id) || !valid_vector(node.budget) {
            return Err(ResourceGraphJournalError::Corrupt);
        }
    }
    if model
        .observation_sequences
        .iter()
        .any(|(node_id, sequence)| *sequence == 0 || !valid_id(node_id))
    {
        return Err(ResourceGraphJournalError::Corrupt);
    }
    let mut max_lease_sequence = 0;
    let mut max_token = 0;
    for (lease_id, lease) in &model.leases {
        let sequence = lease_id
            .strip_prefix("lease-")
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| *value > 0)
            .ok_or(ResourceGraphJournalError::Corrupt)?;
        max_lease_sequence = max_lease_sequence.max(sequence);
        max_token = max_token.max(lease.fencing_token);
        if lease_id != &lease.lease_id
            || !valid_id(&lease.request_id)
            || !valid_id(&lease.owner)
            || !valid_digest(&lease.workload_digest)
            || !valid_digest(&lease.policy_digest)
            || !valid_id(&lease.issuer)
            || !valid_id(&lease.node_id)
            || !valid_vector(lease.claim)
            || lease.lease_epoch == 0
            || lease
                .boot_epoch
                .as_deref()
                .is_some_and(|epoch| !valid_boot_epoch(epoch))
            || lease.permitted_operations.is_empty()
            || lease.permitted_operations.len() > 32
            || lease
                .permitted_operations
                .iter()
                .any(|operation| !valid_id(operation))
            || lease.expires_at_ms <= lease.issued_at_ms
            || lease.expires_at_ms - lease.issued_at_ms > MAX_LEASE_TTL_MS
        {
            return Err(ResourceGraphJournalError::Corrupt);
        }
        match lease.phase {
            LeasePhase::Active => {}
            LeasePhase::Fencing { required_token } => {
                if required_token <= lease.fencing_token {
                    return Err(ResourceGraphJournalError::Corrupt);
                }
                max_token = max_token.max(required_token);
            }
            LeasePhase::Released { fenced_at_token } => {
                if fenced_at_token <= lease.fencing_token {
                    return Err(ResourceGraphJournalError::Corrupt);
                }
                max_token = max_token.max(fenced_at_token);
            }
        }
        let receipt = model
            .requests
            .get(&lease.request_id)
            .ok_or(ResourceGraphJournalError::Corrupt)?;
        if receipt.lease_id != lease.lease_id
            || receipt.request.request_id != lease.request_id
            || receipt.request.owner != lease.owner
            || receipt.request.workload_digest != lease.workload_digest
            || receipt.request.policy_digest != lease.policy_digest
            || receipt.request.issuer != lease.issuer
            || receipt.request.claim != lease.claim
            || receipt.request.permitted_operations != lease.permitted_operations
        {
            return Err(ResourceGraphJournalError::Corrupt);
        }
        validate_request(&receipt.request, 1).map_err(|_| ResourceGraphJournalError::Corrupt)?;
    }
    if model.leases.iter().any(
        |(lease_id, lease)| match model.last_renewals.get(lease_id) {
            None => lease.lease_epoch != 1,
            Some(last) => {
                last.request.lease_id != *lease_id
                    || last.request.owner != lease.owner
                    || last.request.expected_lease_epoch == 0
                    || last.request.expected_fencing_token == 0
                    || last.request.expected_expires_at_ms == 0
                    || last.request.expected_lease_epoch.checked_add(1)
                        != Some(last.result_lease_epoch)
                    || last.result_lease_epoch != lease.lease_epoch
                    || last.result_expires_at_ms != lease.expires_at_ms
                    || last.request.expected_fencing_token != lease.fencing_token
                    || last.request.expected_expires_at_ms >= last.result_expires_at_ms
                    || last.request.ttl_ms == 0
                    || last.request.ttl_ms > MAX_LEASE_TTL_MS
            }
        },
    ) {
        return Err(ResourceGraphJournalError::Corrupt);
    }
    if model
        .reclamation_receipts
        .iter()
        .any(|(lease_id, receipt)| {
            let Some(lease) = model.leases.get(lease_id) else {
                return true;
            };
            let LeasePhase::Released { fenced_at_token } = &lease.phase else {
                return true;
            };
            receipt.lease_id != *lease_id
                || receipt.lease_epoch != lease.lease_epoch
                || receipt.fencing_token != *fenced_at_token
                || !valid_id(&receipt.workload_id)
                || receipt.cgroup_dev == 0
                || receipt.cgroup_ino == 0
                || !valid_boot_epoch(&receipt.boot_epoch)
                || receipt.before_boottime_ns == 0
                || receipt.after_boottime_ns <= receipt.before_boottime_ns
                || !receipt.before_populated
                || receipt.after_populated
                || receipt.before_bytes <= receipt.after_bytes
                || receipt.reclaimed_bytes != receipt.before_bytes - receipt.after_bytes
        })
    {
        return Err(ResourceGraphJournalError::Corrupt);
    }
    if model.next_lease_id <= max_lease_sequence || model.next_fencing_token <= max_token {
        return Err(ResourceGraphJournalError::Corrupt);
    }
    if model
        .requests
        .iter()
        .any(|(request_id, receipt)| request_id != &receipt.request.request_id)
    {
        return Err(ResourceGraphJournalError::Corrupt);
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn subtract_reservations<'a>(
    observation: &ResourceBudgetObservation,
    leases: impl Iterator<Item = &'a ResourceLease>,
) -> ResourceVector {
    let mut held = ResourceVector {
        cpu_millis: 0,
        memory_bytes: 0,
        process_count: 0,
    };
    for lease in leases.filter(|lease| !matches!(lease.phase, LeasePhase::Released { .. })) {
        held.cpu_millis = held.cpu_millis.saturating_add(lease.claim.cpu_millis);
        held.memory_bytes = held.memory_bytes.saturating_add(lease.claim.memory_bytes);
        held.process_count = held.process_count.saturating_add(lease.claim.process_count);
    }
    ResourceVector {
        cpu_millis: observation
            .budget
            .cpu_millis
            .saturating_sub(held.cpu_millis),
        memory_bytes: observation
            .budget
            .memory_bytes
            .saturating_sub(held.memory_bytes),
        process_count: observation
            .budget
            .process_count
            .saturating_sub(held.process_count),
    }
}

/// Validate a resource lease request without mutating graph state. This lets
/// composed admission owners reject malformed input before committing a local
/// capacity hold.
pub fn validate_resource_lease_request(
    request: &ResourceLeaseRequest,
    max_observation_age_ms: u64,
) -> Result<(), ResourceLeaseError> {
    if !valid_id(&request.request_id)
        || !valid_id(&request.owner)
        || !valid_id(&request.issuer)
        || !valid_digest(&request.workload_digest)
        || !valid_digest(&request.policy_digest)
        || !valid_vector(request.claim)
        || request.permitted_operations.is_empty()
        || request.permitted_operations.len() > 32
        || request
            .permitted_operations
            .iter()
            .any(|value| !valid_id(value))
        || request.ttl_ms == 0
        || request.ttl_ms > MAX_LEASE_TTL_MS
        || max_observation_age_ms == 0
    {
        return Err(ResourceLeaseError::InvalidRequest);
    }
    Ok(())
}

fn validate_request(
    request: &ResourceLeaseRequest,
    max_observation_age_ms: u64,
) -> Result<(), ResourceLeaseError> {
    validate_resource_lease_request(request, max_observation_age_ms)
}

fn valid_vector(vector: ResourceVector) -> bool {
    vector.cpu_millis > 0 && vector.memory_bytes > 0 && vector.process_count > 0
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_boot_epoch(value: &str) -> bool {
    value.len() == 36
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const DIGEST_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn vector(cpu: u64, memory: u64, process_count: u64) -> ResourceVector {
        ResourceVector {
            cpu_millis: cpu,
            memory_bytes: memory,
            process_count,
        }
    }

    fn request(request_id: &str, claim: ResourceVector) -> ResourceLeaseRequest {
        ResourceLeaseRequest {
            request_id: request_id.into(),
            owner: "tenant.app".into(),
            workload_digest: DIGEST_A.into(),
            policy_digest: DIGEST_B.into(),
            issuer: "authority.test".into(),
            claim,
            permitted_operations: ["start".into(), "stop".into()].into(),
            ttl_ms: 100,
        }
    }

    fn graph() -> ResourceGraphLeaseModel {
        let mut graph = ResourceGraphLeaseModel::new(8).unwrap();
        graph
            .observe_node(ResourceBudgetObservation {
                node_id: "node-a".into(),
                budget: vector(1000, 1024, 10),
                observed_at_ms: 10,
                age_ms_at_receipt: None,
            })
            .unwrap();
        graph
            .observe_node(ResourceBudgetObservation {
                node_id: "node-b".into(),
                budget: vector(2000, 2048, 20),
                observed_at_ms: 10,
                age_ms_at_receipt: None,
            })
            .unwrap();
        graph
    }

    #[test]
    fn grants_are_idempotent_and_capacity_is_reserved_deterministically() {
        let mut graph = graph();
        let first = graph
            .grant(request("req-one", vector(750, 768, 7)), 10, 50)
            .unwrap();
        assert_eq!(first.node_id, "node-a");
        assert_eq!(
            graph.grant(request("req-one", vector(750, 768, 7)), 10, 50),
            Ok(first.clone())
        );
        assert_eq!(graph.held_capacity("node-a"), Some(vector(250, 256, 3)));

        let second = graph
            .grant(request("req-two", vector(500, 512, 5)), 11, 50)
            .unwrap();
        assert_eq!(second.node_id, "node-b");
        assert_eq!(
            graph.grant(request("req-one", vector(700, 768, 7)), 11, 50),
            Err(ResourceLeaseError::RequestIdReused)
        );
    }

    #[test]
    fn renewal_receipts_must_bind_an_existing_lease_and_valid_cas_epoch() {
        let mut graph = graph();
        let lease = graph
            .grant(request("renewal-receipt", vector(100, 100, 1)), 10, 50)
            .unwrap();
        graph.last_renewals.insert(
            "orphan-lease".into(),
            LastRenewal {
                request: ResourceLeaseRenewalRequest {
                    lease_id: "orphan-lease".into(),
                    owner: lease.owner.clone(),
                    expected_lease_epoch: 1,
                    expected_fencing_token: 1,
                    expected_expires_at_ms: 20,
                    ttl_ms: 100,
                },
                result_lease_epoch: 2,
                result_expires_at_ms: 120,
            },
        );
        assert!(matches!(
            validate_graph_model(&graph),
            Err(ResourceGraphJournalError::Corrupt)
        ));
    }

    #[test]
    fn stale_observations_and_overcommit_are_rejected() {
        let mut graph = graph();
        assert_eq!(
            graph.grant(request("too-large", vector(3000, 2048, 20)), 100, 50),
            Err(ResourceLeaseError::NoEligibleNode)
        );
        assert_eq!(
            graph.grant(request("stale", vector(100, 100, 1)), 100, 50),
            Err(ResourceLeaseError::NoEligibleNode)
        );
        assert_eq!(
            graph.observe_node(ResourceBudgetObservation {
                node_id: "node-a".into(),
                budget: vector(1000, 1024, 10),
                observed_at_ms: 9,
                age_ms_at_receipt: None,
            }),
            Err(ResourceLeaseError::ClockRegression)
        );
    }

    #[test]
    fn expiry_and_revoke_keep_capacity_until_fence_and_drain_are_confirmed() {
        let mut graph = graph();
        let lease = graph
            .grant(request("req-a", vector(1000, 1024, 10)), 10, 50)
            .unwrap();
        assert!(!graph.authorize(
            &lease.lease_id,
            "node-a",
            lease.lease_epoch,
            lease.fencing_token,
            "start",
            110
        ));
        assert_eq!(graph.held_capacity("node-a"), Some(vector(0, 0, 0)));
        let command = graph.begin_fence(&lease.lease_id, 110).unwrap();
        assert!(command.required_token > lease.fencing_token);
        assert_eq!(graph.begin_fence(&lease.lease_id, 110), Ok(command.clone()));

        assert_eq!(
            graph.confirm_fence(
                &command,
                &FenceAcknowledgement {
                    node_id: "node-a".into(),
                    accepted_token: command.required_token,
                    outstanding_effects_drained: false,
                }
            ),
            Ok(false)
        );
        assert_eq!(graph.held_capacity("node-a"), Some(vector(0, 0, 0)));

        let successor = graph.grant(request("req-b", vector(100, 100, 1)), 111, 50);
        assert_eq!(successor, Err(ResourceLeaseError::NoEligibleNode));
        let accepted_token = command.required_token + 5;
        assert_eq!(
            graph.confirm_fence(
                &command,
                &FenceAcknowledgement {
                    node_id: "node-a".into(),
                    accepted_token,
                    outstanding_effects_drained: true,
                }
            ),
            Ok(true)
        );
        assert_eq!(
            graph.confirm_fence(
                &command,
                &FenceAcknowledgement {
                    node_id: "node-a".into(),
                    accepted_token,
                    outstanding_effects_drained: false,
                }
            ),
            Ok(false)
        );
        assert_eq!(
            graph.confirm_fence(
                &command,
                &FenceAcknowledgement {
                    node_id: "node-a".into(),
                    accepted_token,
                    outstanding_effects_drained: true,
                }
            ),
            Ok(true)
        );
        graph
            .observe_node(ResourceBudgetObservation {
                node_id: "node-a".into(),
                budget: vector(1000, 1024, 10),
                observed_at_ms: 112,
                age_ms_at_receipt: None,
            })
            .unwrap();
        let successor = graph
            .grant(request("req-c", vector(100, 100, 1)), 112, 50)
            .unwrap();
        assert_eq!(successor.node_id, "node-a");
        assert!(successor.fencing_token > accepted_token);
    }

    #[test]
    fn mismatched_node_or_stale_fence_ack_cannot_release_reservation() {
        let mut graph = graph();
        let lease = graph
            .grant(request("req-a", vector(100, 100, 1)), 10, 50)
            .unwrap();
        let command = graph.begin_fence(&lease.lease_id, 11).unwrap();
        let wrong_node = FenceAcknowledgement {
            node_id: "node-b".into(),
            accepted_token: command.required_token,
            outstanding_effects_drained: true,
        };
        assert_eq!(graph.confirm_fence(&command, &wrong_node), Ok(false));
        let stale = FenceAcknowledgement {
            node_id: "node-a".into(),
            accepted_token: lease.fencing_token,
            outstanding_effects_drained: true,
        };
        assert_eq!(graph.confirm_fence(&command, &stale), Ok(false));
        assert_eq!(graph.held_capacity("node-a"), Some(vector(900, 924, 9)));
    }

    #[test]
    fn authorization_is_scoped_to_node_token_operation_and_expiry() {
        let mut graph = graph();
        let lease = graph
            .grant(request("req-a", vector(100, 100, 1)), 10, 50)
            .unwrap();
        assert!(graph.authorize(
            &lease.lease_id,
            &lease.node_id,
            lease.lease_epoch,
            lease.fencing_token,
            "start",
            11
        ));
        assert!(!graph.authorize(
            &lease.lease_id,
            "node-b",
            lease.lease_epoch,
            lease.fencing_token,
            "start",
            11
        ));
        assert!(!graph.authorize(
            &lease.lease_id,
            &lease.node_id,
            lease.lease_epoch,
            lease.fencing_token + 1,
            "start",
            11
        ));
        assert!(!graph.authorize(
            &lease.lease_id,
            &lease.node_id,
            lease.lease_epoch,
            lease.fencing_token,
            "delete",
            11
        ));
        assert!(!graph.authorize(
            &lease.lease_id,
            &lease.node_id,
            lease.lease_epoch,
            lease.fencing_token,
            "start",
            110
        ));
    }

    #[test]
    fn authorization_rejects_time_older_than_the_model_clock() {
        let mut graph = graph();
        let lease = graph
            .grant(request("req-a", vector(100, 100, 1)), 10, 50)
            .unwrap();
        graph
            .grant(request("req-b", vector(100, 100, 1)), 20, 50)
            .unwrap();

        assert!(!graph.authorize(
            &lease.lease_id,
            &lease.node_id,
            lease.lease_epoch,
            lease.fencing_token,
            "start",
            15
        ));
        assert!(graph.authorize(
            &lease.lease_id,
            &lease.node_id,
            lease.lease_epoch,
            lease.fencing_token,
            "start",
            20
        ));
    }
}

#[cfg(test)]
mod durable_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn open_after_fork(
        path: &std::path::Path,
        owner_uid: u32,
        max_leases: usize,
    ) -> Result<DurableResourceGraphLeaseModel, ResourceGraphJournalError> {
        crate::test_support::retry_fork_inherited_lock(
            || super::DurableResourceGraphLeaseModel::open(path, owner_uid, max_leases),
            |error| matches!(error, ResourceGraphJournalError::Io(io) if io.kind() == io::ErrorKind::AddrInUse),
        )
    }

    fn open_at_boot(
        path: &std::path::Path,
        owner_uid: u32,
        max_leases: usize,
        boot_epoch: &str,
        now_ms: u64,
    ) -> Result<DurableResourceGraphLeaseModel, ResourceGraphJournalError> {
        crate::test_support::retry_fork_inherited_lock(
            || {
                super::DurableResourceGraphLeaseModel::open_for_boot(
                    path,
                    owner_uid,
                    max_leases,
                    boot_epoch.to_owned(),
                    now_ms,
                )
            },
            |error| matches!(error, ResourceGraphJournalError::Io(io) if io.kind() == io::ErrorKind::AddrInUse),
        )
    }

    #[test]
    fn kernel_boot_clock_opens_and_reopens_graph_in_one_domain() {
        let directory = temp_dir();
        let path = directory.join("graph.json");
        let owner_uid = unsafe { libc::geteuid() };
        let graph =
            DurableResourceGraphLeaseModel::open_on_kernel_boot(&path, owner_uid, 8).unwrap();
        let first_now = graph.last_now_ms().unwrap();
        drop(graph);
        let graph =
            DurableResourceGraphLeaseModel::open_on_kernel_boot(&path, owner_uid, 8).unwrap();
        assert!(graph.last_now_ms().unwrap() >= first_now);
        drop(graph);
        fs::remove_dir_all(directory).unwrap();
    }

    fn temp_dir() -> PathBuf {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ozma-resource-graph-{}-{timestamp}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn capacity(cpu: u64, memory: u64, processes: u64) -> ResourceVector {
        ResourceVector {
            cpu_millis: cpu,
            memory_bytes: memory,
            process_count: processes,
        }
    }

    fn request(id: &str, claim: ResourceVector) -> ResourceLeaseRequest {
        ResourceLeaseRequest {
            request_id: id.into(),
            owner: "tenant.app".into(),
            workload_digest: "a".repeat(64),
            policy_digest: "b".repeat(64),
            issuer: "authority.test".into(),
            claim,
            permitted_operations: ["start".into(), "stop".into()].into(),
            ttl_ms: 100,
        }
    }

    fn observe(graph: &mut DurableResourceGraphLeaseModel) {
        graph
            .observe_node(ResourceBudgetObservation {
                node_id: "node-a".into(),
                budget: capacity(1000, 1024, 10),
                observed_at_ms: 10,
                age_ms_at_receipt: None,
            })
            .unwrap();
    }

    #[test]
    fn durable_renewal_survives_restart_and_keeps_fencing_domain_separate() {
        let directory = temp_dir();
        let path = directory.join("graph.json");
        let owner_uid = unsafe { libc::geteuid() };
        let mut graph = open_after_fork(&path, owner_uid, 8).unwrap();
        observe(&mut graph);
        let lease = graph
            .grant(request("renew-me", capacity(400, 512, 4)), 10, 100)
            .unwrap();
        let renewal = ResourceLeaseRenewalRequest {
            lease_id: lease.lease_id.clone(),
            owner: lease.owner.clone(),
            expected_lease_epoch: lease.lease_epoch,
            expected_fencing_token: lease.fencing_token,
            expected_expires_at_ms: lease.expires_at_ms,
            ttl_ms: 150,
        };
        let renewed = graph.renew(renewal.clone(), 20).unwrap();
        assert_eq!(renewed.lease_epoch, lease.lease_epoch + 1);
        assert_eq!(renewed.fencing_token, lease.fencing_token);
        assert_eq!(renewed.expires_at_ms, 170);
        assert_eq!(graph.held_capacity("node-a"), Some(capacity(600, 512, 6)));
        assert!(!graph.authorize(
            &lease.lease_id,
            &lease.node_id,
            lease.lease_epoch,
            lease.fencing_token,
            "start",
            21,
        ));
        assert!(graph.authorize(
            &renewed.lease_id,
            &renewed.node_id,
            renewed.lease_epoch,
            renewed.fencing_token,
            "start",
            21,
        ));
        drop(graph);

        let mut graph = open_after_fork(&path, owner_uid, 8).unwrap();
        assert_eq!(graph.lease(&lease.lease_id), Some(&renewed));
        assert_eq!(graph.renew(renewal.clone(), 30).unwrap(), renewed);
        let mut altered = renewal.clone();
        altered.ttl_ms += 1;
        assert!(matches!(
            graph.renew(altered, 30),
            Err(ResourceGraphJournalError::Model(
                ResourceLeaseError::RequestIdReused
            ))
        ));
        let mut stale = renewal;
        stale.expected_lease_epoch += 1;
        assert!(matches!(
            graph.renew(stale, 30),
            Err(ResourceGraphJournalError::Model(
                ResourceLeaseError::RenewalConflict
            ))
        ));
        let fence = graph.begin_fence(&lease.lease_id, 170).unwrap();
        assert!(fence.required_token > renewed.fencing_token);
        assert_eq!(graph.held_capacity("node-a"), Some(capacity(600, 512, 6)));
        drop(graph);

        let graph = open_after_fork(&path, owner_uid, 8).unwrap();
        assert_eq!(
            graph.lease(&lease.lease_id).unwrap().phase,
            LeasePhase::Fencing {
                required_token: fence.required_token,
            }
        );
        assert!(!graph.authorize(
            &lease.lease_id,
            &lease.node_id,
            renewed.lease_epoch,
            renewed.fencing_token,
            "start",
            170,
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn restart_preserves_idempotency_reservations_and_fence_state() {
        let directory = temp_dir();
        let path = directory.join("graph.json");
        let owner_uid = unsafe { libc::geteuid() };
        let mut graph = open_after_fork(&path, owner_uid, 8).unwrap();
        observe(&mut graph);
        let lease = graph
            .grant(request("request-a", capacity(400, 512, 4)), 10, 100)
            .unwrap();
        drop(graph);

        let mut graph = open_after_fork(&path, owner_uid, 8).unwrap();
        // The receipt and reservation are one committed snapshot and survive
        // an immediate reopen before an exact request retry.
        assert_eq!(graph.lease(&lease.lease_id), Some(&lease));
        assert_eq!(graph.held_capacity("node-a"), Some(capacity(600, 512, 6)));
        assert_eq!(
            graph
                .grant(request("request-a", capacity(400, 512, 4)), 10, 100)
                .unwrap(),
            lease
        );
        drop(graph);

        let mut graph = open_after_fork(&path, owner_uid, 8).unwrap();
        assert_eq!(graph.held_capacity("node-a"), Some(capacity(600, 512, 6)));
        let fence = graph.begin_fence(&lease.lease_id, 110).unwrap();
        drop(graph);

        let mut graph = open_after_fork(&path, owner_uid, 8).unwrap();
        assert_eq!(
            graph.lease(&lease.lease_id).unwrap().phase,
            LeasePhase::Fencing {
                required_token: fence.required_token
            }
        );
        assert_eq!(graph.begin_fence(&lease.lease_id, 110).unwrap(), fence);
        assert_eq!(graph.held_capacity("node-a"), Some(capacity(600, 512, 6)));
        let accepted_token = fence.required_token + 7;
        assert!(graph
            .confirm_fence(
                &fence,
                &FenceAcknowledgement {
                    node_id: "node-a".into(),
                    accepted_token,
                    outstanding_effects_drained: true,
                },
            )
            .unwrap());
        drop(graph);

        let mut graph = open_after_fork(&path, owner_uid, 8).unwrap();
        assert_eq!(
            graph.lease(&lease.lease_id).unwrap().phase,
            LeasePhase::Released {
                fenced_at_token: accepted_token
            }
        );
        assert_eq!(
            graph.held_capacity("node-a"),
            Some(capacity(1000, 1024, 10))
        );
        graph
            .observe_node(ResourceBudgetObservation {
                node_id: "node-a".into(),
                budget: capacity(1000, 1024, 10),
                observed_at_ms: 111,
                age_ms_at_receipt: None,
            })
            .unwrap();
        let successor = graph
            .grant(request("request-b", capacity(100, 128, 1)), 111, 100)
            .unwrap();
        assert!(successor.fencing_token > accepted_token);
        drop(graph);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn fenced_release_returns_reservation_without_claiming_memory_reclamation() {
        let directory = temp_dir();
        let path = directory.join("graph.json");
        let owner_uid = unsafe { libc::geteuid() };
        let mut graph = open_after_fork(&path, owner_uid, 8).unwrap();
        observe(&mut graph);
        let lease = graph
            .grant(request("release-only", capacity(400, 512, 4)), 10, 100)
            .unwrap();
        assert_eq!(graph.held_capacity("node-a"), Some(capacity(600, 512, 6)));

        let fence = graph.begin_fence(&lease.lease_id, 110).unwrap();
        assert!(graph
            .confirm_fence(
                &fence,
                &FenceAcknowledgement {
                    node_id: "node-a".into(),
                    accepted_token: fence.required_token,
                    outstanding_effects_drained: true,
                },
            )
            .unwrap());

        // The durable graph returns the lease reservation after a newer
        // fence and drain acknowledgement. It has no retained-allocation
        // record or host-measured reclamation receipt: this changed ledger
        // headroom is not evidence that shared memory was physically freed.
        assert_eq!(
            graph.lease(&lease.lease_id).unwrap().phase,
            LeasePhase::Released {
                fenced_at_token: fence.required_token,
            }
        );
        assert_eq!(
            graph.held_capacity("node-a"),
            Some(capacity(1000, 1024, 10))
        );

        drop(graph);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn measured_reclamation_receipt_is_fenced_lease_bound_and_durable() {
        let directory = temp_dir();
        let path = directory.join("graph.json");
        let owner_uid = unsafe { libc::geteuid() };
        let boot = "11111111-2222-4333-8444-555555555555";
        let mut graph = open_at_boot(&path, owner_uid, 8, boot, 10).unwrap();
        graph
            .observe_node(ResourceBudgetObservation {
                node_id: "node-a".into(),
                budget: capacity(1000, 1024, 10),
                observed_at_ms: 10,
                age_ms_at_receipt: None,
            })
            .unwrap();
        let lease = graph
            .grant(request("measured-reclaim", capacity(400, 512, 4)), 10, 100)
            .unwrap();
        let fence = graph.begin_fence(&lease.lease_id, 110).unwrap();
        assert!(graph
            .confirm_fence(
                &fence,
                &FenceAcknowledgement {
                    node_id: "node-a".into(),
                    accepted_token: fence.required_token,
                    outstanding_effects_drained: true,
                },
            )
            .unwrap());
        let released = graph.lease(&lease.lease_id).unwrap().clone();
        let before = crate::cgroup_v2::MemorySample {
            cgroup_dev: 7,
            cgroup_ino: 91,
            boot_id: boot.into(),
            boottime_ns: 100,
            current_bytes: 4096,
            populated: true,
        };
        let after = crate::cgroup_v2::MemorySample {
            current_bytes: 2048,
            populated: false,
            boottime_ns: 200,
            ..before.clone()
        };
        let receipt = RetainedMemoryReclamationReceipt::from_cgroup_samples(
            &released,
            "workload-a",
            &before,
            &after,
        )
        .unwrap();
        let mut invalid = receipt.clone();
        invalid.after_bytes = 4096;
        invalid.reclaimed_bytes = 0;
        assert!(matches!(
            graph.record_reclamation_receipt(invalid),
            Err(ResourceGraphJournalError::Model(
                ResourceLeaseError::InvalidReclamationReceipt
            ))
        ));
        graph.record_reclamation_receipt(receipt.clone()).unwrap();
        assert_eq!(graph.reclamation_receipt(&lease.lease_id), Some(&receipt));
        let capacity_after_release = graph.held_capacity("node-a");
        drop(graph);

        let mut graph = open_at_boot(&path, owner_uid, 8, boot, 111).unwrap();
        assert_eq!(graph.reclamation_receipt(&lease.lease_id), Some(&receipt));
        graph.record_reclamation_receipt(receipt.clone()).unwrap();
        assert_eq!(graph.held_capacity("node-a"), capacity_after_release);
        let mut changed = receipt.clone();
        changed.reclaimed_bytes += 1;
        assert!(matches!(
            graph.record_reclamation_receipt(changed),
            Err(ResourceGraphJournalError::Model(
                ResourceLeaseError::InvalidReclamationReceipt
            ))
        ));
        drop(graph);

        let graph = open_at_boot(
            &path,
            owner_uid,
            8,
            "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            5,
        )
        .unwrap();
        assert!(graph.held_capacity("node-a").is_none());
        assert_eq!(graph.reclamation_receipt(&lease.lease_id), Some(&receipt));
        drop(graph);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn protected_service_reservation_survives_reopen_and_burst_admission() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let directory = temp_dir();
        let path = directory.join("graph.json");
        let owner_uid = unsafe { libc::geteuid() };
        let mut graph = open_after_fork(&path, owner_uid, 16).unwrap();
        graph
            .observe_node(ResourceBudgetObservation {
                node_id: "node-a".into(),
                // Effective capacity is 18 GiB after applying the 2 GiB
                // system reserve once, before any claim is admitted.
                budget: capacity(3000, 18 * GIB, 8),
                observed_at_ms: 10,
                age_ms_at_receipt: None,
            })
            .unwrap();

        let mut protected_request = request("protected-service", capacity(500, 2 * GIB, 1));
        protected_request.owner = "protected.service".into();
        let protected = graph.grant(protected_request, 10, 50).unwrap();

        let mut admitted_burst = Vec::new();
        for index in 1..=5 {
            let mut burst_request = request(&format!("burst-{index}"), capacity(500, 4 * GIB, 1));
            burst_request.owner = "bulk.client".into();
            match graph.grant(burst_request, 10 + index, 50) {
                Ok(lease) => admitted_burst.push(lease),
                Err(ResourceGraphJournalError::Model(ResourceLeaseError::NoEligibleNode)) => {
                    assert_eq!(index, 5);
                    assert_eq!(graph.lease("lease-6"), None);
                }
                other => panic!("unexpected burst admission result: {other:?}"),
            }
        }

        assert_eq!(admitted_burst.len(), 4);
        assert_eq!(graph.held_capacity("node-a"), Some(capacity(500, 0, 3)));
        assert!(graph.authorize(
            &protected.lease_id,
            "node-a",
            protected.lease_epoch,
            protected.fencing_token,
            "start",
            20,
        ));

        // A process/service restart does not discard its durable reservation
        // or let the burst consume the recovery allocation.
        drop(graph);
        let mut graph = open_after_fork(&path, owner_uid, 16).unwrap();
        assert_eq!(graph.lease(&protected.lease_id), Some(&protected));
        assert_eq!(graph.held_capacity("node-a"), Some(capacity(500, 0, 3)));
        assert!(graph.authorize(
            &protected.lease_id,
            "node-a",
            protected.lease_epoch,
            protected.fencing_token,
            "start",
            20,
        ));

        // One bulk lease is reclaimed only after a newer fence and drain ack;
        // then the previously denied request can be admitted by exact body.
        let released = &admitted_burst[0];
        let fence = graph.begin_fence(&released.lease_id, 30).unwrap();
        assert!(graph
            .confirm_fence(
                &fence,
                &FenceAcknowledgement {
                    node_id: "node-a".into(),
                    accepted_token: fence.required_token,
                    outstanding_effects_drained: true,
                },
            )
            .unwrap());
        let mut retry = request("burst-5", capacity(500, 4 * GIB, 1));
        retry.owner = "bulk.client".into();
        assert!(graph.grant(retry, 31, 50).is_ok());
        assert_eq!(graph.held_capacity("node-a"), Some(capacity(500, 0, 3)));
        assert!(graph.authorize(
            &protected.lease_id,
            "node-a",
            protected.lease_epoch,
            protected.fencing_token,
            "start",
            31,
        ));

        drop(graph);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn same_boot_reopen_preserves_fresh_observations_and_active_authority() {
        let directory = temp_dir();
        let path = directory.join("graph.json");
        let owner_uid = unsafe { libc::geteuid() };
        let epoch = "11111111-1111-1111-1111-111111111111";
        let mut graph = open_at_boot(&path, owner_uid, 8, epoch, 100).unwrap();
        graph
            .observe_node(ResourceBudgetObservation {
                node_id: "node-a".into(),
                budget: capacity(1000, 1024, 10),
                observed_at_ms: 100,
                age_ms_at_receipt: None,
            })
            .unwrap();
        let lease = graph
            .grant(request("same-boot", capacity(400, 512, 4)), 100, 100)
            .unwrap();
        drop(graph);

        let graph = open_at_boot(&path, owner_uid, 8, epoch, 101).unwrap();
        assert_eq!(graph.lease(&lease.lease_id), Some(&lease));
        assert_eq!(graph.held_capacity("node-a"), Some(capacity(600, 512, 6)));
        assert!(graph.authorize(
            &lease.lease_id,
            &lease.node_id,
            lease.lease_epoch,
            lease.fencing_token,
            "start",
            101,
        ));
        drop(graph);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn changed_boot_holds_leases_clears_capacity_and_retains_sequence_watermarks() {
        let directory = temp_dir();
        let path = directory.join("graph.json");
        let owner_uid = unsafe { libc::geteuid() };
        let old_epoch = "11111111-1111-1111-1111-111111111111";
        let new_epoch = "22222222-2222-2222-2222-222222222222";
        let mut graph = open_at_boot(&path, owner_uid, 8, old_epoch, 100).unwrap();
        graph
            .observe_node_sequence(
                ResourceBudgetObservation {
                    node_id: "node-a".into(),
                    budget: capacity(1000, 1024, 10),
                    observed_at_ms: 100,
                    age_ms_at_receipt: None,
                },
                7,
            )
            .unwrap();
        let lease = graph
            .grant(request("old-boot-lease", capacity(400, 512, 4)), 100, 100)
            .unwrap();
        drop(graph);

        let mut graph = open_at_boot(&path, owner_uid, 8, new_epoch, 5).unwrap();
        let retained = graph.lease(&lease.lease_id).unwrap();
        assert_eq!(retained.phase, LeasePhase::Active);
        assert_eq!(retained.fencing_token, lease.fencing_token);
        assert_eq!(retained.lease_epoch, lease.lease_epoch);
        assert_eq!(retained.boot_epoch.as_deref(), Some(old_epoch));
        assert_eq!(graph.held_capacity("node-a"), None);
        assert_eq!(graph.observation_sequence("node-a"), Some(7));
        assert!(!graph.authorize(
            &lease.lease_id,
            "node-a",
            lease.lease_epoch,
            lease.fencing_token,
            "start",
            6,
        ));
        assert!(matches!(
            graph.observe_node_sequence(
                ResourceBudgetObservation {
                    node_id: "node-a".into(),
                    budget: capacity(1000, 1024, 10),
                    observed_at_ms: 1,
                    age_ms_at_receipt: None,
                },
                7,
            ),
            Err(ResourceGraphJournalError::Model(
                ResourceLeaseError::ObservationSequenceRollback
            ))
        ));
        graph
            .observe_node_sequence(
                ResourceBudgetObservation {
                    node_id: "node-a".into(),
                    budget: capacity(1000, 1024, 10),
                    observed_at_ms: 5,
                    age_ms_at_receipt: None,
                },
                8,
            )
            .unwrap();
        assert_eq!(graph.held_capacity("node-a"), Some(capacity(600, 512, 6)));
        assert!(matches!(
            graph.grant(request("over-held-capacity", capacity(700, 600, 7)), 6, 100),
            Err(ResourceGraphJournalError::Model(
                ResourceLeaseError::NoEligibleNode
            ))
        ));
        let successor = graph
            .grant(
                request("fits-after-fresh-observation", capacity(600, 512, 6)),
                6,
                100,
            )
            .unwrap();
        assert_eq!(successor.boot_epoch.as_deref(), Some(new_epoch));
        assert_eq!(
            graph.lease(&lease.lease_id).unwrap().phase,
            LeasePhase::Active
        );
        drop(graph);
        assert!(matches!(
            open_after_fork(&path, owner_uid, 8),
            Err(ResourceGraphJournalError::BootEpochRequired)
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn observation_age_larger_than_boot_uptime_has_exact_freshness_cutoff() {
        let directory = temp_dir();
        let path = directory.join("graph.json");
        let owner_uid = unsafe { libc::geteuid() };
        let epoch = "33333333-3333-3333-3333-333333333333";
        let mut graph = open_at_boot(&path, owner_uid, 8, epoch, 10).unwrap();
        graph
            .observe_node(ResourceBudgetObservation {
                node_id: "node-a".into(),
                budget: capacity(1000, 1024, 10),
                observed_at_ms: 10,
                age_ms_at_receipt: Some(500),
            })
            .unwrap();
        assert!(graph
            .grant(
                request("fresh-at-boundary", capacity(100, 128, 1)),
                4510,
                5000,
            )
            .is_ok());
        drop(graph);

        let path = directory.join("other-graph.json");
        let mut graph = open_at_boot(&path, owner_uid, 8, epoch, 10).unwrap();
        graph
            .observe_node(ResourceBudgetObservation {
                node_id: "node-a".into(),
                budget: capacity(1000, 1024, 10),
                observed_at_ms: 10,
                age_ms_at_receipt: Some(500),
            })
            .unwrap();
        assert!(matches!(
            graph.grant(
                request("stale-after-boundary", capacity(100, 128, 1)),
                4511,
                5000,
            ),
            Err(ResourceGraphJournalError::Model(
                ResourceLeaseError::NoEligibleNode
            ))
        ));
        drop(graph);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn truncated_and_incomplete_snapshots_fail_closed_on_reopen() {
        let directory = temp_dir();
        let path = directory.join("graph.json");
        let owner_uid = unsafe { libc::geteuid() };
        drop(open_after_fork(&path, owner_uid, 8).unwrap());
        fs::write(&path, b"{\"version\":1").unwrap();
        assert!(matches!(
            open_after_fork(&path, owner_uid, 8),
            Err(ResourceGraphJournalError::Corrupt)
        ));

        fs::remove_file(&path).unwrap();
        let mut graph = open_after_fork(&path, owner_uid, 8).unwrap();
        observe(&mut graph);
        graph
            .grant(request("request-a", capacity(400, 512, 4)), 10, 100)
            .unwrap();
        drop(graph);

        let mut persisted: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        persisted["model"]["requests"] = serde_json::json!({});
        let model_bytes = serde_json::to_vec(&persisted["model"]).unwrap();
        persisted["sha256"] = serde_json::Value::String(sha256_hex(&model_bytes));
        fs::write(&path, serde_json::to_vec(&persisted).unwrap()).unwrap();
        assert!(matches!(
            open_after_fork(&path, owner_uid, 8),
            Err(ResourceGraphJournalError::Corrupt)
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn denied_call_persists_clock_advance_and_restart_rejects_regression() {
        let directory = temp_dir();
        let path = directory.join("graph.json");
        let owner_uid = unsafe { libc::geteuid() };
        let mut graph = open_after_fork(&path, owner_uid, 8).unwrap();
        observe(&mut graph);
        assert!(matches!(
            graph.grant(request("too-large", capacity(2000, 2048, 20)), 50, 100),
            Err(ResourceGraphJournalError::Model(
                ResourceLeaseError::NoEligibleNode
            ))
        ));
        assert_eq!(graph.last_now_ms(), Some(50));
        drop(graph);

        let mut graph = open_after_fork(&path, owner_uid, 8).unwrap();
        assert_eq!(graph.last_now_ms(), Some(50));
        assert!(matches!(
            graph.grant(request("request-a", capacity(100, 128, 1)), 49, 100),
            Err(ResourceGraphJournalError::Model(
                ResourceLeaseError::ClockRegression
            ))
        ));
        drop(graph);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn single_writer_lock_and_snapshot_checksum_reject_conflicts_and_tampering() {
        let directory = temp_dir();
        let path = directory.join("graph.json");
        let owner_uid = unsafe { libc::geteuid() };
        let graph = open_after_fork(&path, owner_uid, 8).unwrap();
        assert!(matches!(
            DurableResourceGraphLeaseModel::open(&path, owner_uid, 8),
            Err(ResourceGraphJournalError::Io(error))
                if error.kind() == io::ErrorKind::AddrInUse
        ));
        drop(graph);

        let mut persisted: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        persisted["model"]["next_lease_id"] = serde_json::Value::from(42);
        fs::write(&path, serde_json::to_vec(&persisted).unwrap()).unwrap();
        assert!(matches!(
            open_after_fork(&path, owner_uid, 8),
            Err(ResourceGraphJournalError::Corrupt)
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn pre_boot_epoch_journal_version_fails_closed() {
        let directory = temp_dir();
        let path = directory.join("graph.json");
        let owner_uid = unsafe { libc::geteuid() };
        drop(open_after_fork(&path, owner_uid, 8).unwrap());
        let mut persisted: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        persisted["version"] = serde_json::Value::from(JOURNAL_VERSION - 1);
        fs::write(&path, serde_json::to_vec(&persisted).unwrap()).unwrap();
        assert!(matches!(
            open_after_fork(&path, owner_uid, 8),
            Err(ResourceGraphJournalError::Corrupt)
        ));
        fs::remove_dir_all(directory).unwrap();
    }
}
