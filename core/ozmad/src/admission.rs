//! One-node resource observation, reservation, and local lease model.
//!
//! The controller accepts observations from a local adapter and never
//! manufactures capacity when an observation is unknown. Reservations are
//! local admission records; this module does not issue mesh authority, fence
//! another node, or enforce resource limits in a kernel or process backend.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const PERSISTED_FORMAT: u32 = 1;
const MAX_PERSISTED_BYTES: u64 = 16 * 1024 * 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub const MAX_REQUEST_ID_BYTES: usize = 128;
pub const MAX_WORKLOAD_ID_BYTES: usize = 128;
pub const MAX_LEASE_TTL_MS: u64 = 24 * 60 * 60 * 1_000;
pub const MAX_RETAINED_RESERVATIONS: usize = 4_096;
pub const MAX_RETAINED_REQUEST_RECEIPTS: usize = 8_192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceDimension {
    CpuMillis,
    MemoryBytes,
    ProcessCount,
    StorageBytes,
}

impl ResourceDimension {
    fn maximum(self) -> u64 {
        match self {
            Self::CpuMillis => 1_000_000,
            Self::MemoryBytes | Self::StorageBytes => 1_u64 << 50,
            Self::ProcessCount => 1_000_000,
        }
    }
}

/// Strength the backend can actually apply for one local resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementStrength {
    Hard,
    BestEffort,
    ObserveOnly,
    Unsupported,
}

impl EnforcementStrength {
    fn rank(self) -> u8 {
        match self {
            Self::Hard => 3,
            Self::BestEffort => 2,
            Self::ObserveOnly => 1,
            Self::Unsupported => 0,
        }
    }
}

/// Minimum strength requested by the trusted local admission caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MinimumEnforcement {
    Hard,
    BestEffort,
    ObserveOnly,
}

impl MinimumEnforcement {
    fn rank(self) -> u8 {
        match self {
            Self::Hard => 3,
            Self::BestEffort => 2,
            Self::ObserveOnly => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownCapacityReason {
    NotObserved,
    Stale,
    BackendUnavailable,
    InvalidObservation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapacityObservation {
    Known(u64),
    Unknown(UnknownCapacityReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceClaim {
    pub units: u64,
    pub minimum_enforcement: MinimumEnforcement,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalAdmissionRequest {
    pub request_id: String,
    pub workload_id: String,
    pub expected_revision: u64,
    pub lease_ttl_ms: u64,
    pub claims: BTreeMap<ResourceDimension, ResourceClaim>,
    #[serde(default)]
    pub storage: Option<StorageReservationScope>,
}

/// Canonical identity for a storage reservation. `accounting_pool_id` must
/// identify the underlying accounting budget, so mount aliases share it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageReservationScope {
    pub accounting_pool_id: String,
    pub volume_id: String,
    pub exclusive: bool,
}

/// Fresh caller-supplied storage capacity. No host probing is performed here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoragePoolObservation {
    pub accounting_pool_id: String,
    pub capacity_bytes: u64,
    pub reserved_headroom_bytes: u64,
    pub observed_at_ms: u64,
    pub max_age_ms: u64,
}

impl LocalAdmissionRequest {
    /// Validate an admission request without recording a decision. Composed
    /// owners use this before persisting an external reservation intent.
    pub fn validate(&self) -> Result<(), AdmissionError> {
        if !valid_token(&self.request_id, MAX_REQUEST_ID_BYTES)
            || !valid_token(&self.workload_id, MAX_WORKLOAD_ID_BYTES)
        {
            return Err(AdmissionError::Invalid("request or workload ID"));
        }
        if !(1..=MAX_LEASE_TTL_MS).contains(&self.lease_ttl_ms) {
            return Err(AdmissionError::Invalid("lease TTL"));
        }
        if self.claims.is_empty() || self.claims.len() > 4 {
            return Err(AdmissionError::Invalid("resource claim count"));
        }
        for (dimension, claim) in &self.claims {
            if claim.units == 0 || claim.units > dimension.maximum() {
                return Err(AdmissionError::Invalid("resource claim amount"));
            }
        }
        if let Some(storage) = &self.storage {
            if !valid_token(&storage.accounting_pool_id, MAX_WORKLOAD_ID_BYTES)
                || !valid_token(&storage.volume_id, MAX_WORKLOAD_ID_BYTES)
                || storage.exclusive != self.claims.contains_key(&ResourceDimension::StorageBytes)
            {
                return Err(AdmissionError::Invalid("storage reservation scope"));
            }
        } else if self.claims.contains_key(&ResourceDimension::StorageBytes) {
            return Err(AdmissionError::Invalid("storage reservation scope"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationState {
    Active,
    /// The old monotonic clock epoch cannot prove this lease expired. Capacity
    /// remains held until an explicit release or policy revocation resolves it.
    RecoveryHold,
    /// Trusted local workload coordination converted this expiring grant to
    /// a persistent hold before committing desired state. It remains reserved
    /// across clock epochs until observed termination is durably confirmed.
    Committed,
    Released,
    Revoked,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalReservation {
    pub reservation_id: String,
    pub caller_id: String,
    pub request_id: String,
    pub workload_id: String,
    pub revision: u64,
    pub expires_at_ms: u64,
    pub claims: BTreeMap<ResourceDimension, ResourceClaim>,
    #[serde(default)]
    pub storage: Option<StorageReservationScope>,
    pub state: ReservationState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdmissionDenial {
    StorageVolumeBusy {
        accounting_pool_id: String,
        volume_id: String,
    },
    StorageObservationUnknown {
        accounting_pool_id: String,
        reason: UnknownCapacityReason,
    },
    CapacityUnknown {
        dimension: ResourceDimension,
        reason: UnknownCapacityReason,
    },
    CapacityExceeded {
        dimension: ResourceDimension,
        capacity: u64,
        reserved: u64,
        requested: u64,
    },
    EnforcementInsufficient {
        dimension: ResourceDimension,
        required: MinimumEnforcement,
        available: EnforcementStrength,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum AdmissionDisposition {
    Granted(LocalReservation),
    Denied(AdmissionDenial),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionReceipt {
    pub caller_id: String,
    pub request_id: String,
    pub revision: u64,
    pub disposition: AdmissionDisposition,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionSnapshot {
    pub revision: u64,
    pub observed: BTreeMap<ResourceDimension, CapacityObservation>,
    pub enforcement: BTreeMap<ResourceDimension, EnforcementStrength>,
    pub reserved: BTreeMap<ResourceDimension, u64>,
    pub reservations: Vec<LocalReservation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionError {
    Invalid(&'static str),
    ResourceExhausted(AdmissionHistoryKind),
    RevisionConflict { expected: u64, actual: u64 },
    IdempotencyConflict,
    ReservationNotFound,
    CallerMismatch,
    ClockRegressed { previous_ms: u64, current_ms: u64 },
    ClockOverflow,
    RevisionExhausted,
    ArithmeticOverflow,
    ReservationNotCommittable,
    Persistence(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionHistoryKind {
    Reservations,
    RequestReceipts,
}

impl std::fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(field) => write!(f, "invalid admission {field}"),
            Self::ResourceExhausted(history) => {
                write!(f, "admission {history:?} history is full")
            }
            Self::RevisionConflict { expected, actual } => {
                write!(
                    f,
                    "admission revision conflict: expected {expected}, actual {actual}"
                )
            }
            Self::IdempotencyConflict => write!(f, "request ID reused with different contents"),
            Self::ReservationNotFound => write!(f, "reservation not found"),
            Self::CallerMismatch => write!(f, "reservation belongs to another caller"),
            Self::ClockRegressed {
                previous_ms,
                current_ms,
            } => write!(
                f,
                "monotonic clock regressed from {previous_ms} to {current_ms}"
            ),
            Self::ClockOverflow => write!(f, "lease expiration overflow"),
            Self::RevisionExhausted => write!(f, "admission revision exhausted"),
            Self::ArithmeticOverflow => write!(f, "resource accounting overflow"),
            Self::ReservationNotCommittable => {
                write!(f, "reservation is no longer active or recoverable")
            }
            Self::Persistence(error) => write!(f, "admission persistence failed: {error}"),
        }
    }
}

impl std::error::Error for AdmissionError {}

/// Inject a monotonic clock. Values are milliseconds from an arbitrary local
/// epoch and must not be serialized as wall-clock lease authority.
pub trait MonotonicClock {
    fn now_ms(&self) -> u64;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestRecord {
    request: LocalAdmissionRequest,
    receipt: AdmissionReceipt,
}

#[derive(Debug, Clone, Copy)]
struct AdmissionLimits {
    reservations: usize,
    request_receipts: usize,
}

impl AdmissionLimits {
    const DEFAULT: Self = Self {
        reservations: MAX_RETAINED_RESERVATIONS,
        request_receipts: MAX_RETAINED_REQUEST_RECEIPTS,
    };

    fn validate(self) -> Result<Self, AdmissionError> {
        if self.reservations == 0
            || self.reservations > MAX_RETAINED_RESERVATIONS
            || self.request_receipts == 0
            || self.request_receipts > MAX_RETAINED_REQUEST_RECEIPTS
        {
            return Err(AdmissionError::Invalid("history limits"));
        }
        Ok(self)
    }
}

/// One-node admission controller. `new` is in-memory; `open_persistent` adds
/// crash-safe local state, but does not add authentication, kernel enforcement,
/// signed authority or distributed fencing.
pub struct LocalAdmissionController<C> {
    clock: C,
    last_clock_ms: u64,
    revision: u64,
    observed: BTreeMap<ResourceDimension, CapacityObservation>,
    storage_pools: BTreeMap<String, StoragePoolObservation>,
    enforcement: BTreeMap<ResourceDimension, EnforcementStrength>,
    reservations: BTreeMap<String, LocalReservation>,
    requests: BTreeMap<(String, String), RequestRecord>,
    next_reservation_id: u64,
    limits: AdmissionLimits,
    persistence: Option<PersistenceHandle>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedAdmission {
    format: u32,
    revision: u64,
    observed: Vec<(ResourceDimension, CapacityObservation)>,
    #[serde(default)]
    storage_pools: Vec<StoragePoolObservation>,
    enforcement: Vec<(ResourceDimension, EnforcementStrength)>,
    reservations: Vec<LocalReservation>,
    requests: Vec<((String, String), RequestRecord)>,
    next_reservation_id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ControllerState {
    last_clock_ms: u64,
    revision: u64,
    observed: BTreeMap<ResourceDimension, CapacityObservation>,
    storage_pools: BTreeMap<String, StoragePoolObservation>,
    enforcement: BTreeMap<ResourceDimension, EnforcementStrength>,
    reservations: BTreeMap<String, LocalReservation>,
    requests: BTreeMap<(String, String), RequestRecord>,
    next_reservation_id: u64,
}

struct PersistenceHandle {
    path: PathBuf,
    _lock: File,
}

impl<C: MonotonicClock> LocalAdmissionController<C> {
    pub fn new(clock: C, enforcement: BTreeMap<ResourceDimension, EnforcementStrength>) -> Self {
        Self::with_limits(clock, enforcement, AdmissionLimits::DEFAULT)
    }

    fn with_limits(
        clock: C,
        enforcement: BTreeMap<ResourceDimension, EnforcementStrength>,
        limits: AdmissionLimits,
    ) -> Self {
        let limits = limits.validate().expect("built-in limits are valid");
        let now = clock.now_ms();
        Self {
            clock,
            last_clock_ms: now,
            revision: 0,
            observed: ResourceDimension::all()
                .into_iter()
                .map(|dimension| {
                    (
                        dimension,
                        CapacityObservation::Unknown(UnknownCapacityReason::NotObserved),
                    )
                })
                .collect(),
            storage_pools: BTreeMap::new(),
            enforcement,
            reservations: BTreeMap::new(),
            requests: BTreeMap::new(),
            next_reservation_id: 0,
            limits,
            persistence: None,
        }
    }

    /// Open a process-crash durable admission journal. The containing
    /// directory must already exist, be owned by this effective UID, and have
    /// no group/other permissions. A single writer is enforced for the
    /// lifetime of this controller.
    ///
    /// Monotonic lease deadlines do not survive reboot. On every reopen,
    /// active reservations become `RecoveryHold` and continue consuming
    /// capacity until explicitly released or revoked. No deadline is compared
    /// across clock epochs.
    pub fn open_persistent(
        path: impl Into<PathBuf>,
        clock: C,
        enforcement: BTreeMap<ResourceDimension, EnforcementStrength>,
    ) -> Result<Self, AdmissionError> {
        let path = path.into();
        let lock = acquire_persistence_lock(&path).map_err(persistence_error)?;
        let limits = AdmissionLimits::DEFAULT;
        let mut controller = Self::with_limits(clock, enforcement, limits);
        let handle = PersistenceHandle { path, _lock: lock };
        match read_persisted(&handle.path, limits)? {
            Some(persisted) => {
                let supplied_enforcement = controller.enforcement.clone();
                if persisted
                    .enforcement
                    .iter()
                    .copied()
                    .collect::<BTreeMap<_, _>>()
                    != supplied_enforcement
                {
                    return Err(AdmissionError::Invalid(
                        "persisted enforcement policy mismatch",
                    ));
                }
                controller.restore_persisted(persisted)?;
                // A persisted monotonic deadline belongs to an earlier
                // controller epoch. Retain its capacity conservatively.
                let mut recovered_active = false;
                for reservation in controller.reservations.values_mut() {
                    if reservation.state == ReservationState::Active {
                        reservation.state = ReservationState::RecoveryHold;
                        recovered_active = true;
                    }
                }
                // Pool observations carry monotonic timestamps from the prior
                // controller epoch and cannot establish freshness after reopen.
                let had_storage_observations = !controller.storage_pools.is_empty();
                controller.storage_pools.clear();
                if recovered_active || had_storage_observations {
                    controller.revision = controller
                        .revision
                        .checked_add(1)
                        .ok_or(AdmissionError::RevisionExhausted)?;
                }
                controller.last_clock_ms = controller.clock.now_ms();
                controller.persistence = Some(handle);
                controller.persist_current()?;
            }
            None => {
                controller.persistence = Some(handle);
                controller.persist_current()?;
            }
        }
        Ok(controller)
    }

    fn state(&self) -> ControllerState {
        ControllerState {
            last_clock_ms: self.last_clock_ms,
            revision: self.revision,
            observed: self.observed.clone(),
            storage_pools: self.storage_pools.clone(),
            enforcement: self.enforcement.clone(),
            reservations: self.reservations.clone(),
            requests: self.requests.clone(),
            next_reservation_id: self.next_reservation_id,
        }
    }

    fn restore_state(&mut self, state: ControllerState) {
        self.last_clock_ms = state.last_clock_ms;
        self.revision = state.revision;
        self.observed = state.observed;
        self.storage_pools = state.storage_pools;
        self.enforcement = state.enforcement;
        self.reservations = state.reservations;
        self.requests = state.requests;
        self.next_reservation_id = state.next_reservation_id;
    }

    fn finish<T>(
        &mut self,
        before: ControllerState,
        result: Result<T, AdmissionError>,
    ) -> Result<T, AdmissionError> {
        if self.has_persistable_change(&before) && self.persistence.is_some() {
            if let Err(error) = self.persist_current() {
                self.restore_state(before);
                return Err(error);
            }
        }
        result
    }

    fn has_persistable_change(&self, before: &ControllerState) -> bool {
        self.revision != before.revision
            || self.observed != before.observed
            || self.storage_pools != before.storage_pools
            || self.enforcement != before.enforcement
            || self.reservations != before.reservations
            || self.requests != before.requests
            || self.next_reservation_id != before.next_reservation_id
    }

    fn persist_current(&self) -> Result<(), AdmissionError> {
        let Some(handle) = &self.persistence else {
            return Ok(());
        };
        let persisted = PersistedAdmission {
            format: PERSISTED_FORMAT,
            revision: self.revision,
            observed: self.observed.iter().map(|(k, v)| (*k, *v)).collect(),
            storage_pools: self.storage_pools.values().cloned().collect(),
            enforcement: self.enforcement.iter().map(|(k, v)| (*k, *v)).collect(),
            reservations: self.reservations.values().cloned().collect(),
            requests: self
                .requests
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            next_reservation_id: self.next_reservation_id,
        };
        validate_persisted(&persisted, self.limits)?;
        let bytes = serde_json::to_vec(&persisted)
            .map_err(|error| persistence_error(io::Error::other(error)))?;
        if bytes.len() as u64 > MAX_PERSISTED_BYTES {
            return Err(AdmissionError::ResourceExhausted(
                AdmissionHistoryKind::RequestReceipts,
            ));
        }
        atomic_write(&handle.path, &bytes).map_err(persistence_error)
    }

    fn restore_persisted(&mut self, persisted: PersistedAdmission) -> Result<(), AdmissionError> {
        validate_persisted(&persisted, self.limits)?;
        self.revision = persisted.revision;
        self.observed = persisted.observed.into_iter().collect();
        self.storage_pools = persisted
            .storage_pools
            .into_iter()
            .map(|p| (p.accounting_pool_id.clone(), p))
            .collect();
        self.enforcement = persisted.enforcement.into_iter().collect();
        self.reservations = persisted
            .reservations
            .into_iter()
            .map(|reservation| (reservation.reservation_id.clone(), reservation))
            .collect();
        self.requests = persisted.requests.into_iter().collect();
        self.next_reservation_id = persisted.next_reservation_id;
        Ok(())
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Read the controller's monotonic time source while enforcing its
    /// nonregression invariant. Composed journals use this clock domain when
    /// calculating shared lease deadlines.
    pub fn monotonic_now_ms(&mut self) -> Result<u64, AdmissionError> {
        let before = self.state();
        let result = self.checked_now();
        self.finish(before, result)
    }

    /// Replace the local observed capacity snapshot using compare-and-set.
    /// Failed or stale measurements must be represented as `Unknown` rather
    /// than retaining an unmarked old value.
    pub fn update_observations(
        &mut self,
        expected_revision: u64,
        observations: BTreeMap<ResourceDimension, CapacityObservation>,
    ) -> Result<u64, AdmissionError> {
        let before = self.state();
        let result = (|| {
            let now = self.checked_now()?;
            self.expire_due(now)?;
            self.check_revision(expected_revision)?;
            if observations.len() != ResourceDimension::all().len()
                || ResourceDimension::all()
                    .iter()
                    .any(|dimension| !observations.contains_key(dimension))
            {
                return Err(AdmissionError::Invalid("incomplete observation snapshot"));
            }
            let mut candidate = BTreeMap::new();
            for (dimension, observation) in observations {
                if let CapacityObservation::Known(value) = observation {
                    if value > dimension.maximum() {
                        return Err(AdmissionError::Invalid("observed capacity"));
                    }
                }
                candidate.insert(dimension, observation);
            }
            if candidate != self.observed {
                self.revision = self.next_revision()?;
                self.observed = candidate;
            }
            Ok(self.revision)
        })();
        self.finish(before, result)
    }

    /// Install caller-provided capacity for a canonical accounting pool.
    /// Mount aliases must use one ID; headroom is subtracted once at admission.
    pub fn update_storage_pool(
        &mut self,
        expected_revision: u64,
        observation: StoragePoolObservation,
    ) -> Result<u64, AdmissionError> {
        let before = self.state();
        let result = (|| {
            let now = self.checked_now()?;
            self.expire_due(now)?;
            self.check_revision(expected_revision)?;
            if !valid_token(&observation.accounting_pool_id, MAX_WORKLOAD_ID_BYTES)
                || observation.capacity_bytes == 0
                || observation.capacity_bytes > ResourceDimension::StorageBytes.maximum()
                || observation.reserved_headroom_bytes >= observation.capacity_bytes
                || observation.max_age_ms == 0
                || observation.observed_at_ms > now
                || now.saturating_sub(observation.observed_at_ms) > observation.max_age_ms
            {
                return Err(AdmissionError::Invalid("storage pool observation"));
            }
            if self.storage_pools.get(&observation.accounting_pool_id) != Some(&observation) {
                self.storage_pools
                    .insert(observation.accounting_pool_id.clone(), observation);
                self.revision = self.next_revision()?;
            }
            Ok(self.revision)
        })();
        self.finish(before, result)
    }

    /// Remove a pool observation after a failed refresh. Existing reservations
    /// remain held, while new claims fail closed until fresh data is supplied.
    pub fn forget_storage_pool(
        &mut self,
        expected_revision: u64,
        accounting_pool_id: &str,
    ) -> Result<u64, AdmissionError> {
        let before = self.state();
        let result = (|| {
            self.checked_now()?;
            self.expire_due(self.last_clock_ms)?;
            self.check_revision(expected_revision)?;
            if !valid_token(accounting_pool_id, MAX_WORKLOAD_ID_BYTES) {
                return Err(AdmissionError::Invalid("storage accounting pool ID"));
            }
            if self.storage_pools.remove(accounting_pool_id).is_some() {
                self.revision = self.next_revision()?;
            }
            Ok(self.revision)
        })();
        self.finish(before, result)
    }

    /// Record an admission decision. Each new valid decision, including a
    /// denial, is retained as a receipt and advances the controller revision.
    /// Exact retries return their original
    /// disposition before checking the current revision; a reused ID with
    /// changed input is rejected. A replayed grant is the original receipt,
    /// not proof that the reservation remains active; inspect `snapshot()` for
    /// current lease state.
    pub fn admit(
        &mut self,
        caller_id: &str,
        request: LocalAdmissionRequest,
    ) -> Result<AdmissionReceipt, AdmissionError> {
        request.validate()?;
        if !valid_token(caller_id, MAX_WORKLOAD_ID_BYTES) {
            return Err(AdmissionError::Invalid("caller ID"));
        }
        let key = (caller_id.to_owned(), request.request_id.clone());
        if let Some(record) = self.requests.get(&key) {
            if record.request == request {
                return Ok(record.receipt.clone());
            }
            return Err(AdmissionError::IdempotencyConflict);
        }
        if self.requests.len() >= self.limits.request_receipts {
            return Err(AdmissionError::ResourceExhausted(
                AdmissionHistoryKind::RequestReceipts,
            ));
        }

        let before = self.state();
        let result = (|| {
            let now = self.checked_now()?;
            self.expire_due(now)?;
            self.check_revision(request.expected_revision)?;
            let revision = self.next_revision()?;
            let disposition = self.evaluate(caller_id, &request, now)?;
            let disposition = match disposition {
                AdmissionDisposition::Granted(mut reservation) => {
                    if self.reservations.len() >= self.limits.reservations {
                        return Err(AdmissionError::ResourceExhausted(
                            AdmissionHistoryKind::Reservations,
                        ));
                    }
                    self.next_reservation_id = self
                        .next_reservation_id
                        .checked_add(1)
                        .ok_or(AdmissionError::RevisionExhausted)?;
                    reservation.reservation_id = format!("local-{}", self.next_reservation_id);
                    reservation.revision = revision;
                    self.reservations
                        .insert(reservation.reservation_id.clone(), reservation.clone());
                    AdmissionDisposition::Granted(reservation)
                }
                denied => denied,
            };
            self.revision = revision;
            let receipt = AdmissionReceipt {
                caller_id: caller_id.to_owned(),
                request_id: request.request_id.clone(),
                revision,
                disposition,
            };
            self.requests.insert(
                key,
                RequestRecord {
                    request,
                    receipt: receipt.clone(),
                },
            );
            Ok(receipt)
        })();
        self.finish(before, result)
    }

    /// Release a reservation owned by `caller_id`. Workload coordinators call
    /// this only after the linked desired revision is observed stopped.
    /// Repeated release is idempotent and retains historical receipts.
    pub fn release(
        &mut self,
        caller_id: &str,
        expected_revision: u64,
        reservation_id: &str,
    ) -> Result<u64, AdmissionError> {
        let before = self.state();
        let result = (|| {
            let now = self.checked_now()?;
            self.expire_due(now)?;
            self.check_revision(expected_revision)?;
            let reservation = self
                .reservations
                .get(reservation_id)
                .ok_or(AdmissionError::ReservationNotFound)?;
            if reservation.caller_id != caller_id {
                return Err(AdmissionError::CallerMismatch);
            }
            if matches!(
                reservation.state,
                ReservationState::Active
                    | ReservationState::RecoveryHold
                    | ReservationState::Committed
            ) {
                let revision = self.next_revision()?;
                self.reservations
                    .get_mut(reservation_id)
                    .expect("reservation was just found")
                    .state = ReservationState::Released;
                self.revision = revision;
            }
            Ok(self.revision)
        })();
        self.finish(before, result)
    }

    /// Locally revoke a reservation after policy changes. This method is for a
    /// trusted policy adapter; it does not itself prove remote authority.
    pub fn revoke(
        &mut self,
        expected_revision: u64,
        reservation_id: &str,
    ) -> Result<u64, AdmissionError> {
        let before = self.state();
        let result = (|| {
            let now = self.checked_now()?;
            self.expire_due(now)?;
            self.check_revision(expected_revision)?;
            let reservation = self
                .reservations
                .get(reservation_id)
                .ok_or(AdmissionError::ReservationNotFound)?;
            if matches!(
                reservation.state,
                ReservationState::Active
                    | ReservationState::RecoveryHold
                    | ReservationState::Committed
            ) {
                let revision = self.next_revision()?;
                self.reservations
                    .get_mut(reservation_id)
                    .expect("reservation was just found")
                    .state = ReservationState::Revoked;
                self.revision = revision;
            }
            Ok(self.revision)
        })();
        self.finish(before, result)
    }

    pub fn snapshot(&mut self) -> Result<AdmissionSnapshot, AdmissionError> {
        let before = self.state();
        let result = (|| {
            let now = self.checked_now()?;
            self.expire_due(now)?;
            let mut reserved = BTreeMap::new();
            for dimension in ResourceDimension::all() {
                reserved.insert(dimension, self.reserved_for(dimension)?);
            }
            Ok(AdmissionSnapshot {
                revision: self.revision,
                observed: self.observed.clone(),
                enforcement: self.enforcement.clone(),
                reserved,
                reservations: self.reservations.values().cloned().collect(),
            })
        })();
        self.finish(before, result)
    }

    /// Convert a short-lived admission grant into a persistent workload hold.
    /// This is called before the workload desired-state journal is mutated.
    /// If that later write fails or the process crashes, capacity remains
    /// conservatively held and can be recovered by retrying the same request.
    pub fn commit_reservation(
        &mut self,
        caller_id: &str,
        reservation_id: &str,
    ) -> Result<u64, AdmissionError> {
        let before = self.state();
        let result = (|| {
            let now = self.checked_now()?;
            self.expire_due(now)?;
            let reservation = self
                .reservations
                .get(reservation_id)
                .ok_or(AdmissionError::ReservationNotFound)?;
            if reservation.caller_id != caller_id {
                return Err(AdmissionError::CallerMismatch);
            }
            match reservation.state {
                ReservationState::Committed => Ok(self.revision),
                ReservationState::Active | ReservationState::RecoveryHold => {
                    let revision = self.next_revision()?;
                    self.reservations
                        .get_mut(reservation_id)
                        .expect("reservation was just found")
                        .state = ReservationState::Committed;
                    self.revision = revision;
                    Ok(revision)
                }
                ReservationState::Released
                | ReservationState::Revoked
                | ReservationState::Expired => Err(AdmissionError::ReservationNotCommittable),
            }
        })();
        self.finish(before, result)
    }

    fn evaluate(
        &self,
        caller_id: &str,
        request: &LocalAdmissionRequest,
        now: u64,
    ) -> Result<AdmissionDisposition, AdmissionError> {
        for (dimension, claim) in &request.claims {
            if let Some(scope) = &request.storage {
                if scope.exclusive
                    && self.reservations.values().any(|r| {
                        matches!(
                            r.state,
                            ReservationState::Active
                                | ReservationState::RecoveryHold
                                | ReservationState::Committed
                        ) && r.storage.as_ref().is_some_and(|s| {
                            s.exclusive
                                && s.accounting_pool_id == scope.accounting_pool_id
                                && s.volume_id == scope.volume_id
                        })
                    })
                {
                    return Ok(AdmissionDisposition::Denied(
                        AdmissionDenial::StorageVolumeBusy {
                            accounting_pool_id: scope.accounting_pool_id.clone(),
                            volume_id: scope.volume_id.clone(),
                        },
                    ));
                }
            }
            let strength = self
                .enforcement
                .get(dimension)
                .copied()
                .unwrap_or(EnforcementStrength::Unsupported);
            if strength.rank() < claim.minimum_enforcement.rank() {
                return Ok(AdmissionDisposition::Denied(
                    AdmissionDenial::EnforcementInsufficient {
                        dimension: *dimension,
                        required: claim.minimum_enforcement,
                        available: strength,
                    },
                ));
            }
            let capacity =
                if *dimension == ResourceDimension::StorageBytes {
                    let scope = request.storage.as_ref().expect("validated storage claim");
                    let Some(pool) = self.storage_pools.get(&scope.accounting_pool_id) else {
                        return Ok(AdmissionDisposition::Denied(
                            AdmissionDenial::StorageObservationUnknown {
                                accounting_pool_id: scope.accounting_pool_id.clone(),
                                reason: UnknownCapacityReason::NotObserved,
                            },
                        ));
                    };
                    if now.saturating_sub(pool.observed_at_ms) > pool.max_age_ms {
                        return Ok(AdmissionDisposition::Denied(
                            AdmissionDenial::StorageObservationUnknown {
                                accounting_pool_id: scope.accounting_pool_id.clone(),
                                reason: UnknownCapacityReason::Stale,
                            },
                        ));
                    }
                    pool.capacity_bytes - pool.reserved_headroom_bytes
                } else {
                    match self.observed.get(dimension).copied().unwrap_or(
                        CapacityObservation::Unknown(UnknownCapacityReason::NotObserved),
                    ) {
                        CapacityObservation::Known(value) => value,
                        CapacityObservation::Unknown(reason) => {
                            return Ok(AdmissionDisposition::Denied(
                                AdmissionDenial::CapacityUnknown {
                                    dimension: *dimension,
                                    reason,
                                },
                            ));
                        }
                    }
                };
            let reserved = if *dimension == ResourceDimension::StorageBytes {
                self.reservations
                    .values()
                    .filter(|r| {
                        matches!(
                            r.state,
                            ReservationState::Active
                                | ReservationState::RecoveryHold
                                | ReservationState::Committed
                        )
                    })
                    .filter(|r| {
                        r.storage.as_ref().is_some_and(|s| {
                            s.accounting_pool_id
                                == request.storage.as_ref().unwrap().accounting_pool_id
                        })
                    })
                    .filter_map(|r| r.claims.get(dimension))
                    .try_fold(0_u64, |sum, c| {
                        sum.checked_add(c.units)
                            .ok_or(AdmissionError::ArithmeticOverflow)
                    })?
            } else {
                self.reserved_for(*dimension)?
            };
            if reserved
                .checked_add(claim.units)
                .ok_or(AdmissionError::ArithmeticOverflow)?
                > capacity
            {
                return Ok(AdmissionDisposition::Denied(
                    AdmissionDenial::CapacityExceeded {
                        dimension: *dimension,
                        capacity,
                        reserved,
                        requested: claim.units,
                    },
                ));
            }
        }
        let expires_at_ms = now
            .checked_add(request.lease_ttl_ms)
            .ok_or(AdmissionError::ClockOverflow)?;
        Ok(AdmissionDisposition::Granted(LocalReservation {
            reservation_id: String::new(),
            caller_id: caller_id.to_owned(),
            request_id: request.request_id.clone(),
            workload_id: request.workload_id.clone(),
            revision: 0,
            expires_at_ms,
            claims: request.claims.clone(),
            storage: request.storage.clone(),
            state: ReservationState::Active,
        }))
    }

    fn reserved_for(&self, dimension: ResourceDimension) -> Result<u64, AdmissionError> {
        self.reservations
            .values()
            .filter(|reservation| {
                matches!(
                    reservation.state,
                    ReservationState::Active
                        | ReservationState::RecoveryHold
                        | ReservationState::Committed
                )
            })
            .filter_map(|reservation| reservation.claims.get(&dimension))
            .try_fold(0_u64, |total, claim| {
                total
                    .checked_add(claim.units)
                    .ok_or(AdmissionError::ArithmeticOverflow)
            })
    }

    fn expire_due(&mut self, now: u64) -> Result<(), AdmissionError> {
        let has_due = self.reservations.values().any(|reservation| {
            reservation.state == ReservationState::Active && reservation.expires_at_ms <= now
        });
        if has_due {
            let revision = self.next_revision()?;
            for reservation in self.reservations.values_mut() {
                if reservation.state == ReservationState::Active && reservation.expires_at_ms <= now
                {
                    reservation.state = ReservationState::Expired;
                }
            }
            self.revision = revision;
        }
        Ok(())
    }

    fn checked_now(&mut self) -> Result<u64, AdmissionError> {
        let now = self.clock.now_ms();
        if now < self.last_clock_ms {
            return Err(AdmissionError::ClockRegressed {
                previous_ms: self.last_clock_ms,
                current_ms: now,
            });
        }
        self.last_clock_ms = now;
        Ok(now)
    }

    fn check_revision(&self, expected: u64) -> Result<(), AdmissionError> {
        if expected == self.revision {
            Ok(())
        } else {
            Err(AdmissionError::RevisionConflict {
                expected,
                actual: self.revision,
            })
        }
    }

    fn next_revision(&self) -> Result<u64, AdmissionError> {
        self.revision
            .checked_add(1)
            .ok_or(AdmissionError::RevisionExhausted)
    }
}

impl ResourceDimension {
    fn all() -> [Self; 4] {
        [
            Self::CpuMillis,
            Self::MemoryBytes,
            Self::ProcessCount,
            Self::StorageBytes,
        ]
    }
}

fn valid_token(value: &str, limit: usize) -> bool {
    !value.is_empty()
        && value.len() <= limit
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn persistence_error(error: io::Error) -> AdmissionError {
    AdmissionError::Persistence(error.to_string())
}

fn validate_private_parent(path: &Path) -> io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let metadata = fs::symlink_metadata(parent)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.mode() & 0o300 != 0o300
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "admission journal parent must be an owned private directory",
        ));
    }
    Ok(())
}

fn acquire_persistence_lock(path: &Path) -> io::Result<File> {
    validate_private_parent(path)?;
    let mut lock_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "journal has no filename"))?
        .to_os_string();
    lock_name.push(".lock");
    let lock_path = path.with_file_name(lock_name);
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
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "admission lock must be an owned private regular file",
        ));
    }
    // SAFETY: `file` owns a valid descriptor for the duration of this call.
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "another admission controller holds the journal lock",
            ));
        }
        return Err(error);
    }
    Ok(file)
}

fn read_persisted(
    path: &Path,
    limits: AdmissionLimits,
) -> Result<Option<PersistedAdmission>, AdmissionError> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(persistence_error(error)),
    };
    let metadata = file.metadata().map_err(persistence_error)?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.len() > MAX_PERSISTED_BYTES
    {
        return Err(AdmissionError::Invalid("persistent journal file"));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_PERSISTED_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(persistence_error)?;
    if bytes.len() as u64 > MAX_PERSISTED_BYTES {
        return Err(AdmissionError::Invalid("persistent journal size"));
    }
    let persisted: PersistedAdmission = serde_json::from_slice(&bytes)
        .map_err(|_| AdmissionError::Invalid("persistent journal"))?;
    validate_persisted(&persisted, limits)?;
    Ok(Some(persisted))
}

fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    validate_private_parent(path)?;
    match fs::symlink_metadata(path) {
        Ok(metadata)
            if metadata.file_type().is_symlink()
                || !metadata.is_file()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.mode() & 0o077 != 0 =>
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "admission journal target must be an owned private regular file",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temp = parent.join(format!(".admission-{}-{sequence}.tmp", unsafe {
        libc::getpid()
    }));
    let mut options = OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = options.open(&temp)?;
    let write_result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        File::open(parent)?.sync_all()
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    write_result
}

fn validate_persisted(
    persisted: &PersistedAdmission,
    limits: AdmissionLimits,
) -> Result<(), AdmissionError> {
    if persisted.format != PERSISTED_FORMAT
        || persisted.observed.len() != ResourceDimension::all().len()
        || persisted.enforcement.len() > ResourceDimension::all().len()
        || persisted.reservations.len() > limits.reservations
        || persisted.requests.len() > limits.request_receipts
    {
        return Err(AdmissionError::Invalid(
            "persistent journal bounds or format",
        ));
    }
    let observed: BTreeMap<_, _> = persisted.observed.iter().copied().collect();
    if observed.len() != persisted.observed.len()
        || ResourceDimension::all()
            .iter()
            .any(|dimension| !observed.contains_key(dimension))
        || persisted.observed.iter().any(|(dimension, observation)| {
            matches!(observation, CapacityObservation::Known(value) if *value > dimension.maximum())
        })
    {
        return Err(AdmissionError::Invalid("persistent observations"));
    }
    let mut pool_ids = BTreeMap::new();
    for pool in &persisted.storage_pools {
        if !valid_token(&pool.accounting_pool_id, MAX_WORKLOAD_ID_BYTES)
            || pool.capacity_bytes == 0
            || pool.capacity_bytes > ResourceDimension::StorageBytes.maximum()
            || pool.reserved_headroom_bytes >= pool.capacity_bytes
            || pool.max_age_ms == 0
            || pool_ids
                .insert(pool.accounting_pool_id.clone(), ())
                .is_some()
        {
            return Err(AdmissionError::Invalid("persistent storage pools"));
        }
    }
    let enforcement: BTreeMap<_, _> = persisted.enforcement.iter().copied().collect();
    if enforcement.len() != persisted.enforcement.len() {
        return Err(AdmissionError::Invalid("persistent enforcement"));
    }

    let mut reservations = BTreeMap::new();
    for reservation in &persisted.reservations {
        if !valid_token(&reservation.reservation_id, MAX_WORKLOAD_ID_BYTES)
            || !valid_token(&reservation.caller_id, MAX_WORKLOAD_ID_BYTES)
            || !valid_token(&reservation.request_id, MAX_REQUEST_ID_BYTES)
            || !valid_token(&reservation.workload_id, MAX_WORKLOAD_ID_BYTES)
            || reservation.revision == 0
            || reservation.revision > persisted.revision
            || reservation.claims.is_empty()
            || reservation.claims.len() > ResourceDimension::all().len()
            || reservation
                .claims
                .iter()
                .any(|(dimension, claim)| claim.units == 0 || claim.units > dimension.maximum())
            || reservation.storage.as_ref().is_some_and(|scope| {
                !valid_token(&scope.accounting_pool_id, MAX_WORKLOAD_ID_BYTES)
                    || !valid_token(&scope.volume_id, MAX_WORKLOAD_ID_BYTES)
                    || !scope.exclusive
            })
            || reservations
                .insert(reservation.reservation_id.clone(), reservation)
                .is_some()
        {
            return Err(AdmissionError::Invalid("persistent reservation"));
        }
    }
    let mut request_keys = BTreeMap::new();
    for (key, record) in &persisted.requests {
        let (caller, request_id) = key;
        record.request.validate()?;
        if !valid_token(caller, MAX_WORKLOAD_ID_BYTES)
            || !valid_token(request_id, MAX_REQUEST_ID_BYTES)
            || caller != &record.receipt.caller_id
            || request_id != &record.request.request_id
            || key
                != &(
                    record.receipt.caller_id.clone(),
                    record.receipt.request_id.clone(),
                )
            || record.receipt.revision == 0
            || record.receipt.revision > persisted.revision
            || request_keys.insert(key.clone(), ()).is_some()
        {
            return Err(AdmissionError::Invalid("persistent request receipt"));
        }
        if let AdmissionDisposition::Granted(receipt_reservation) = &record.receipt.disposition {
            let Some(current) = reservations.get(&receipt_reservation.reservation_id) else {
                return Err(AdmissionError::Invalid("receipt reservation missing"));
            };
            if current.caller_id != receipt_reservation.caller_id
                || current.request_id != receipt_reservation.request_id
                || current.workload_id != receipt_reservation.workload_id
                || current.revision != receipt_reservation.revision
                || current.claims != receipt_reservation.claims
                || current.storage != receipt_reservation.storage
                || receipt_reservation.state != ReservationState::Active
                || receipt_reservation.revision != record.receipt.revision
            {
                return Err(AdmissionError::Invalid("receipt reservation mismatch"));
            }
        }
    }
    let max_id = reservations
        .keys()
        .filter_map(|id| id.strip_prefix("local-")?.parse::<u64>().ok())
        .max()
        .unwrap_or(0);
    if persisted.next_reservation_id < max_id {
        return Err(AdmissionError::Invalid("persistent reservation sequence"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    use std::rc::Rc;

    #[derive(Clone, Default)]
    struct TestClock(Rc<Cell<u64>>);

    impl TestClock {
        fn at(now: u64) -> Self {
            Self(Rc::new(Cell::new(now)))
        }
        fn set(&self, now: u64) {
            self.0.set(now);
        }
    }

    impl MonotonicClock for TestClock {
        fn now_ms(&self) -> u64 {
            self.0.get()
        }
    }

    fn controller(
        clock: TestClock,
        capacity: CapacityObservation,
        enforcement: EnforcementStrength,
    ) -> LocalAdmissionController<TestClock> {
        controller_with_limits(clock, capacity, enforcement, AdmissionLimits::DEFAULT)
    }

    fn controller_with_limits(
        clock: TestClock,
        capacity: CapacityObservation,
        enforcement: EnforcementStrength,
        limits: AdmissionLimits,
    ) -> LocalAdmissionController<TestClock> {
        let mut controller = LocalAdmissionController::with_limits(
            clock,
            BTreeMap::from([(ResourceDimension::MemoryBytes, enforcement)]),
            limits,
        );
        let mut observations = ResourceDimension::all()
            .into_iter()
            .map(|dimension| {
                (
                    dimension,
                    CapacityObservation::Unknown(UnknownCapacityReason::NotObserved),
                )
            })
            .collect::<BTreeMap<_, _>>();
        observations.insert(ResourceDimension::MemoryBytes, capacity);
        controller.update_observations(0, observations).unwrap();
        controller
    }

    fn persistent_test_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ozma-admission-{label}-{}-{}",
            unsafe { libc::geteuid() },
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn memory_enforcement() -> BTreeMap<ResourceDimension, EnforcementStrength> {
        BTreeMap::from([(ResourceDimension::MemoryBytes, EnforcementStrength::Hard)])
    }

    fn all_unknown_with_memory(
        capacity: CapacityObservation,
    ) -> BTreeMap<ResourceDimension, CapacityObservation> {
        ResourceDimension::all()
            .into_iter()
            .map(|dimension| {
                let observation = if dimension == ResourceDimension::MemoryBytes {
                    capacity
                } else {
                    CapacityObservation::Unknown(UnknownCapacityReason::NotObserved)
                };
                (dimension, observation)
            })
            .collect()
    }

    fn request(
        id: &str,
        expected_revision: u64,
        amount: u64,
        minimum_enforcement: MinimumEnforcement,
        ttl: u64,
    ) -> LocalAdmissionRequest {
        LocalAdmissionRequest {
            request_id: id.into(),
            workload_id: format!("workload-{id}"),
            expected_revision,
            lease_ttl_ms: ttl,
            claims: BTreeMap::from([(
                ResourceDimension::MemoryBytes,
                ResourceClaim {
                    units: amount,
                    minimum_enforcement,
                },
            )]),
            storage: None,
        }
    }

    fn storage_request(
        id: &str,
        expected_revision: u64,
        bytes: u64,
        pool: &str,
        volume: &str,
    ) -> LocalAdmissionRequest {
        LocalAdmissionRequest {
            request_id: id.into(),
            workload_id: format!("workload-{id}"),
            expected_revision,
            lease_ttl_ms: 1_000,
            claims: BTreeMap::from([(
                ResourceDimension::StorageBytes,
                ResourceClaim {
                    units: bytes,
                    minimum_enforcement: MinimumEnforcement::Hard,
                },
            )]),
            storage: Some(StorageReservationScope {
                accounting_pool_id: pool.into(),
                volume_id: volume.into(),
                exclusive: true,
            }),
        }
    }

    fn storage_controller(clock: TestClock) -> LocalAdmissionController<TestClock> {
        LocalAdmissionController::new(
            clock,
            BTreeMap::from([(ResourceDimension::StorageBytes, EnforcementStrength::Hard)]),
        )
    }

    #[test]
    fn storage_scope_can_be_admitted_with_other_resource_claims() {
        let clock = TestClock::at(10);
        let mut c = LocalAdmissionController::new(
            clock,
            BTreeMap::from([
                (ResourceDimension::MemoryBytes, EnforcementStrength::Hard),
                (
                    ResourceDimension::StorageBytes,
                    EnforcementStrength::ObserveOnly,
                ),
            ]),
        );
        let revision = c
            .update_observations(0, all_unknown_with_memory(CapacityObservation::Known(100)))
            .unwrap();
        let revision = c
            .update_storage_pool(revision, pool("pool-a", 10, 100, 10, 100))
            .unwrap();
        let mut request = request("mixed", revision, 40, MinimumEnforcement::Hard, 1000);
        request.claims.insert(
            ResourceDimension::StorageBytes,
            ResourceClaim {
                units: 20,
                minimum_enforcement: MinimumEnforcement::ObserveOnly,
            },
        );
        request.storage = Some(StorageReservationScope {
            accounting_pool_id: "pool-a".into(),
            volume_id: "volume-a".into(),
            exclusive: true,
        });
        assert!(matches!(
            c.admit("owner", request).unwrap().disposition,
            AdmissionDisposition::Granted(_)
        ));
    }

    fn pool(id: &str, now: u64, capacity: u64, headroom: u64, age: u64) -> StoragePoolObservation {
        StoragePoolObservation {
            accounting_pool_id: id.into(),
            capacity_bytes: capacity,
            reserved_headroom_bytes: headroom,
            observed_at_ms: now,
            max_age_ms: age,
        }
    }

    #[test]
    fn storage_pool_budget_is_headroom_adjusted_and_exclusive_by_canonical_identity() {
        let clock = TestClock::at(10);
        let mut c = storage_controller(clock.clone());
        assert_eq!(
            c.update_storage_pool(0, pool("pool-a", 10, 100, 20, 100))
                .unwrap(),
            1
        );
        assert!(matches!(
            c.admit("owner", storage_request("one", 1, 80, "pool-a", "vol-1"))
                .unwrap()
                .disposition,
            AdmissionDisposition::Granted(_)
        ));
        let busy = c
            .admit("other", storage_request("two", 2, 1, "pool-a", "vol-1"))
            .unwrap();
        assert!(matches!(
            busy.disposition,
            AdmissionDisposition::Denied(AdmissionDenial::StorageVolumeBusy { .. })
        ));
        let over = c
            .admit("other", storage_request("three", 3, 1, "pool-a", "vol-2"))
            .unwrap();
        assert!(matches!(
            over.disposition,
            AdmissionDisposition::Denied(AdmissionDenial::CapacityExceeded {
                capacity: 80,
                reserved: 80,
                ..
            })
        ));
        // An alias uses the same canonical pool budget and cannot create a second capacity.
        let alias = c
            .admit("alias", storage_request("four", 4, 1, "pool-a", "vol-3"))
            .unwrap();
        assert!(matches!(
            alias.disposition,
            AdmissionDisposition::Denied(AdmissionDenial::CapacityExceeded { .. })
        ));
    }

    const STORAGE_EXCLUSIVE_REOPEN_JOURNAL: &str = "OZMA_STORAGE_EXCLUSIVE_REOPEN_JOURNAL";

    #[test]
    fn storage_exclusive_reopen_child_probe() {
        let Ok(path) = std::env::var(STORAGE_EXCLUSIVE_REOPEN_JOURNAL) else {
            return;
        };
        let enforcement =
            BTreeMap::from([(ResourceDimension::StorageBytes, EnforcementStrength::Hard)]);
        let mut controller =
            LocalAdmissionController::open_persistent(path, TestClock::at(20), enforcement)
                .unwrap();
        let snapshot = controller.snapshot().unwrap();
        assert_eq!(snapshot.reservations.len(), 1);
        assert_eq!(
            snapshot.reservations[0].state,
            ReservationState::RecoveryHold
        );

        let collision = controller
            .admit(
                "bob",
                storage_request(
                    "cross-process-collision",
                    snapshot.revision,
                    1,
                    "pool-a",
                    "vol-1",
                ),
            )
            .unwrap();
        assert!(matches!(
            collision.disposition,
            AdmissionDisposition::Denied(AdmissionDenial::StorageVolumeBusy {
                ref accounting_pool_id,
                ref volume_id,
            }) if accounting_pool_id == "pool-a" && volume_id == "vol-1"
        ));
    }

    #[test]
    fn exclusive_storage_reservation_blocks_cross_process_retry_after_owner_exit() {
        let dir = persistent_test_dir("exclusive-cross-process");
        let journal = dir.join("admission-v1.json");
        let enforcement =
            BTreeMap::from([(ResourceDimension::StorageBytes, EnforcementStrength::Hard)]);
        let mut controller =
            LocalAdmissionController::open_persistent(&journal, TestClock::at(10), enforcement)
                .unwrap();
        controller
            .update_storage_pool(0, pool("pool-a", 10, 100, 0, 100))
            .unwrap();
        let reservation = controller
            .admit(
                "alice",
                storage_request("first-exclusive", 1, 10, "pool-a", "vol-1"),
            )
            .unwrap();
        assert!(matches!(
            reservation.disposition,
            AdmissionDisposition::Granted(_)
        ));
        assert_eq!(
            controller.snapshot().unwrap().reservations[0].state,
            ReservationState::Active
        );
        drop(controller);

        let child = Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("admission::tests::storage_exclusive_reopen_child_probe")
            .arg("--nocapture")
            .env(STORAGE_EXCLUSIVE_REOPEN_JOURNAL, &journal)
            .status()
            .unwrap();
        assert!(child.success(), "storage reservation child failed: {child}");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn storage_unknown_and_stale_observations_fail_closed() {
        let clock = TestClock::at(10);
        let mut c = storage_controller(clock.clone());
        let unknown = c
            .admit("owner", storage_request("unknown", 0, 1, "pool-a", "vol"))
            .unwrap();
        assert!(matches!(
            unknown.disposition,
            AdmissionDisposition::Denied(AdmissionDenial::StorageObservationUnknown {
                reason: UnknownCapacityReason::NotObserved,
                ..
            })
        ));
        assert_eq!(
            c.update_storage_pool(1, pool("pool-a", 10, 100, 0, 1))
                .unwrap(),
            2
        );
        clock.set(12);
        let stale = c
            .admit("owner", storage_request("stale", 2, 1, "pool-a", "vol"))
            .unwrap();
        assert!(matches!(
            stale.disposition,
            AdmissionDisposition::Denied(AdmissionDenial::StorageObservationUnknown {
                reason: UnknownCapacityReason::Stale,
                ..
            })
        ));
    }

    #[test]
    fn storage_reservation_and_pool_observation_recover_in_existing_journal() {
        let dir = persistent_test_dir("storage-recovery");
        let journal = dir.join("admission.json");
        let clock = TestClock::at(10);
        let enforcement = BTreeMap::from([
            (ResourceDimension::MemoryBytes, EnforcementStrength::Hard),
            (
                ResourceDimension::StorageBytes,
                EnforcementStrength::ObserveOnly,
            ),
        ]);
        let mut c =
            LocalAdmissionController::open_persistent(&journal, clock.clone(), enforcement.clone())
                .unwrap();
        let revision = c
            .update_observations(0, all_unknown_with_memory(CapacityObservation::Known(100)))
            .unwrap();
        let revision = c
            .update_storage_pool(revision, pool("pool-a", 10, 100, 10, 100))
            .unwrap();
        let mut mixed = storage_request("held", revision, 20, "pool-a", "vol-1");
        mixed.claims.insert(
            ResourceDimension::MemoryBytes,
            ResourceClaim {
                units: 40,
                minimum_enforcement: MinimumEnforcement::Hard,
            },
        );
        mixed
            .claims
            .get_mut(&ResourceDimension::StorageBytes)
            .unwrap()
            .minimum_enforcement = MinimumEnforcement::ObserveOnly;
        let grant = c.admit("owner", mixed).unwrap();
        assert!(matches!(
            grant.disposition,
            AdmissionDisposition::Granted(_)
        ));
        drop(c);
        let mut recovered =
            LocalAdmissionController::open_persistent(&journal, TestClock::at(0), enforcement)
                .unwrap();
        let snapshot = recovered.snapshot().unwrap();
        assert_eq!(
            snapshot.reservations[0].state,
            ReservationState::RecoveryHold
        );
        assert_eq!(
            snapshot.reservations[0].storage.as_ref().unwrap().volume_id,
            "vol-1"
        );
        assert_eq!(snapshot.reservations[0].claims.len(), 2);
        assert_eq!(
            snapshot.reservations[0].claims[&ResourceDimension::StorageBytes].units,
            20
        );
        assert_eq!(
            snapshot.reservations[0].claims[&ResourceDimension::MemoryBytes].units,
            40
        );
        let mut collision = storage_request("collision", snapshot.revision, 1, "pool-a", "vol-1");
        collision
            .claims
            .get_mut(&ResourceDimension::StorageBytes)
            .unwrap()
            .minimum_enforcement = MinimumEnforcement::ObserveOnly;
        let denied = recovered.admit("other", collision).unwrap();
        assert!(matches!(
            denied.disposition,
            AdmissionDisposition::Denied(AdmissionDenial::StorageVolumeBusy { .. })
        ));
        let mut new_volume = storage_request("new-volume", denied.revision, 1, "pool-a", "vol-2");
        new_volume
            .claims
            .get_mut(&ResourceDimension::StorageBytes)
            .unwrap()
            .minimum_enforcement = MinimumEnforcement::ObserveOnly;
        let unknown = recovered.admit("other", new_volume).unwrap();
        assert!(matches!(
            unknown.disposition,
            AdmissionDisposition::Denied(AdmissionDenial::StorageObservationUnknown {
                reason: UnknownCapacityReason::NotObserved,
                ..
            })
        ));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn reservations_account_separately_and_deny_overcommit() {
        let mut controller = controller(
            TestClock::at(100),
            CapacityObservation::Known(100),
            EnforcementStrength::Hard,
        );
        let first = controller
            .admit(
                "user-a",
                request("r1", 1, 70, MinimumEnforcement::Hard, 1_000),
            )
            .unwrap();
        assert!(matches!(
            first.disposition,
            AdmissionDisposition::Granted(_)
        ));
        let second = controller
            .admit(
                "user-b",
                request("r2", 2, 40, MinimumEnforcement::Hard, 1_000),
            )
            .unwrap();
        assert_eq!(
            second.disposition,
            AdmissionDisposition::Denied(AdmissionDenial::CapacityExceeded {
                dimension: ResourceDimension::MemoryBytes,
                capacity: 100,
                reserved: 70,
                requested: 40,
            })
        );
        let snapshot = controller.snapshot().unwrap();
        assert_eq!(
            snapshot.observed[&ResourceDimension::MemoryBytes],
            CapacityObservation::Known(100)
        );
        assert_eq!(snapshot.reserved[&ResourceDimension::MemoryBytes], 70);
        assert_eq!(snapshot.revision, 3);
    }

    #[test]
    fn exact_retry_replays_original_grant_before_revision_check() {
        let mut controller = controller(
            TestClock::at(0),
            CapacityObservation::Known(100),
            EnforcementStrength::Hard,
        );
        let request = request("request-1", 1, 50, MinimumEnforcement::Hard, 500);
        let first = controller.admit("caller", request.clone()).unwrap();
        let second = controller.admit("caller", request).unwrap();
        assert_eq!(first, second);
        assert_eq!(controller.revision(), 2);
    }

    #[test]
    fn request_id_reuse_with_different_body_is_denied() {
        let mut controller = controller(
            TestClock::at(0),
            CapacityObservation::Known(100),
            EnforcementStrength::Hard,
        );
        controller
            .admit(
                "caller",
                request("request-1", 1, 50, MinimumEnforcement::Hard, 500),
            )
            .unwrap();
        assert_eq!(
            controller.admit(
                "caller",
                request("request-1", 1, 40, MinimumEnforcement::Hard, 500)
            ),
            Err(AdmissionError::IdempotencyConflict)
        );
    }

    #[test]
    fn stale_expected_revision_has_no_resource_side_effect() {
        let mut controller = controller(
            TestClock::at(0),
            CapacityObservation::Known(100),
            EnforcementStrength::Hard,
        );
        assert!(matches!(
            controller.admit(
                "caller",
                request("request-1", 0, 50, MinimumEnforcement::Hard, 500)
            ),
            Err(AdmissionError::RevisionConflict {
                expected: 0,
                actual: 1
            })
        ));
        let snapshot = controller.snapshot().unwrap();
        assert_eq!(snapshot.reserved[&ResourceDimension::MemoryBytes], 0);
    }

    #[test]
    fn unsupported_hard_enforcement_is_rejected_even_with_capacity() {
        let mut controller = controller(
            TestClock::at(0),
            CapacityObservation::Known(100),
            EnforcementStrength::BestEffort,
        );
        let receipt = controller
            .admit(
                "caller",
                request("request-1", 1, 50, MinimumEnforcement::Hard, 500),
            )
            .unwrap();
        assert_eq!(
            receipt.disposition,
            AdmissionDisposition::Denied(AdmissionDenial::EnforcementInsufficient {
                dimension: ResourceDimension::MemoryBytes,
                required: MinimumEnforcement::Hard,
                available: EnforcementStrength::BestEffort,
            })
        );
        assert_eq!(
            controller.snapshot().unwrap().reserved[&ResourceDimension::MemoryBytes],
            0
        );
    }

    #[test]
    fn unknown_and_failed_capacity_observations_fail_closed() {
        let mut controller = controller(
            TestClock::at(0),
            CapacityObservation::Unknown(UnknownCapacityReason::BackendUnavailable),
            EnforcementStrength::Hard,
        );
        let receipt = controller
            .admit(
                "caller",
                request("request-1", 1, 1, MinimumEnforcement::Hard, 500),
            )
            .unwrap();
        assert_eq!(
            receipt.disposition,
            AdmissionDisposition::Denied(AdmissionDenial::CapacityUnknown {
                dimension: ResourceDimension::MemoryBytes,
                reason: UnknownCapacityReason::BackendUnavailable,
            })
        );
        assert_eq!(
            controller.snapshot().unwrap().reserved[&ResourceDimension::MemoryBytes],
            0
        );
    }

    #[test]
    fn stale_observation_replaces_prior_capacity_and_denies_use_of_old_value() {
        let mut controller = controller(
            TestClock::at(0),
            CapacityObservation::Known(100),
            EnforcementStrength::Hard,
        );
        let observations = ResourceDimension::all()
            .into_iter()
            .map(|dimension| {
                let value = if dimension == ResourceDimension::MemoryBytes {
                    CapacityObservation::Unknown(UnknownCapacityReason::Stale)
                } else {
                    CapacityObservation::Unknown(UnknownCapacityReason::NotObserved)
                };
                (dimension, value)
            })
            .collect();
        assert_eq!(controller.update_observations(1, observations).unwrap(), 2);
        let receipt = controller
            .admit(
                "caller",
                request("stale-1", 2, 1, MinimumEnforcement::Hard, 500),
            )
            .unwrap();
        assert_eq!(
            receipt.disposition,
            AdmissionDisposition::Denied(AdmissionDenial::CapacityUnknown {
                dimension: ResourceDimension::MemoryBytes,
                reason: UnknownCapacityReason::Stale,
            })
        );
        let snapshot = controller.snapshot().unwrap();
        assert_eq!(
            snapshot.observed[&ResourceDimension::MemoryBytes],
            CapacityObservation::Unknown(UnknownCapacityReason::Stale)
        );
        assert_eq!(snapshot.reserved[&ResourceDimension::MemoryBytes], 0);
    }

    #[test]
    fn partial_observation_update_cannot_preserve_unmarked_stale_capacity() {
        let mut controller = controller(
            TestClock::at(0),
            CapacityObservation::Known(100),
            EnforcementStrength::Hard,
        );
        assert_eq!(
            controller.update_observations(
                1,
                BTreeMap::from([(
                    ResourceDimension::MemoryBytes,
                    CapacityObservation::Known(90)
                )]),
            ),
            Err(AdmissionError::Invalid("incomplete observation snapshot"))
        );
        assert_eq!(
            controller.snapshot().unwrap().observed[&ResourceDimension::MemoryBytes],
            CapacityObservation::Known(100)
        );
    }

    #[test]
    fn lease_expiry_releases_capacity_and_changes_revision() {
        let clock = TestClock::at(10);
        let mut controller = controller(
            clock.clone(),
            CapacityObservation::Known(10),
            EnforcementStrength::Hard,
        );
        let grant = controller
            .admit(
                "caller",
                request("request-1", 1, 10, MinimumEnforcement::Hard, 10),
            )
            .unwrap();
        let AdmissionDisposition::Granted(reservation) = grant.disposition else {
            panic!("expected grant");
        };
        assert_eq!(
            controller.snapshot().unwrap().reserved[&ResourceDimension::MemoryBytes],
            10
        );
        clock.set(20);
        let snapshot = controller.snapshot().unwrap();
        assert_eq!(snapshot.revision, 3);
        assert_eq!(snapshot.reserved[&ResourceDimension::MemoryBytes], 0);
        assert_eq!(snapshot.reservations[0].state, ReservationState::Expired);
        assert_eq!(
            snapshot.reservations[0].reservation_id,
            reservation.reservation_id
        );
    }

    #[test]
    fn local_revoke_and_owner_release_are_idempotent_and_scoped() {
        let mut controller = controller(
            TestClock::at(0),
            CapacityObservation::Known(100),
            EnforcementStrength::Hard,
        );
        let grant = controller
            .admit(
                "caller-a",
                request("request-1", 1, 40, MinimumEnforcement::Hard, 500),
            )
            .unwrap();
        let AdmissionDisposition::Granted(reservation) = grant.disposition else {
            panic!("expected grant");
        };
        assert_eq!(
            controller.release("caller-b", 2, &reservation.reservation_id),
            Err(AdmissionError::CallerMismatch)
        );
        assert_eq!(
            controller.revoke(2, &reservation.reservation_id).unwrap(),
            3
        );
        assert_eq!(
            controller.revoke(3, &reservation.reservation_id).unwrap(),
            3
        );
        assert_eq!(
            controller.snapshot().unwrap().reserved[&ResourceDimension::MemoryBytes],
            0
        );

        let grant = controller
            .admit(
                "caller-a",
                request("request-2", 3, 30, MinimumEnforcement::Hard, 500),
            )
            .unwrap();
        let AdmissionDisposition::Granted(reservation) = grant.disposition else {
            panic!("expected grant");
        };
        assert_eq!(
            controller
                .release("caller-a", 4, &reservation.reservation_id)
                .unwrap(),
            5
        );
        assert_eq!(
            controller
                .release("caller-a", 5, &reservation.reservation_id)
                .unwrap(),
            5
        );
    }

    #[test]
    fn regressing_clock_fails_closed_without_expiring_early() {
        let clock = TestClock::at(100);
        let mut controller = controller(
            clock.clone(),
            CapacityObservation::Known(100),
            EnforcementStrength::Hard,
        );
        controller
            .admit(
                "caller",
                request("request-1", 1, 20, MinimumEnforcement::Hard, 50),
            )
            .unwrap();
        clock.set(99);
        assert_eq!(
            controller.snapshot(),
            Err(AdmissionError::ClockRegressed {
                previous_ms: 100,
                current_ms: 99,
            })
        );
    }

    #[test]
    fn denied_decision_is_receipted_and_advances_revision() {
        let mut controller = controller(
            TestClock::at(0),
            CapacityObservation::Unknown(UnknownCapacityReason::BackendUnavailable),
            EnforcementStrength::Hard,
        );
        let request = request("denied-1", 1, 1, MinimumEnforcement::Hard, 500);
        let first = controller.admit("caller", request.clone()).unwrap();
        assert_eq!(first.revision, 2);
        assert!(matches!(first.disposition, AdmissionDisposition::Denied(_)));
        assert_eq!(controller.revision(), 2);
        assert_eq!(controller.admit("caller", request).unwrap(), first);
        assert_eq!(controller.revision(), 2);
    }

    #[test]
    fn terminal_reservations_are_retained_and_reservation_history_exhaustion_fails_closed() {
        let mut controller = controller_with_limits(
            TestClock::at(0),
            CapacityObservation::Known(100),
            EnforcementStrength::Hard,
            AdmissionLimits {
                reservations: 1,
                request_receipts: 3,
            },
        );
        let first_request = request("first", 1, 10, MinimumEnforcement::Hard, 500);
        let first = controller.admit("caller", first_request.clone()).unwrap();
        let AdmissionDisposition::Granted(ref reservation) = first.disposition else {
            panic!("expected grant");
        };
        assert_eq!(
            controller
                .release("caller", 2, &reservation.reservation_id)
                .unwrap(),
            3
        );

        let second_request = request("second", 3, 10, MinimumEnforcement::Hard, 500);
        assert_eq!(
            controller.admit("caller", second_request.clone()),
            Err(AdmissionError::ResourceExhausted(
                AdmissionHistoryKind::Reservations
            ))
        );
        assert_eq!(
            controller.admit("caller", second_request),
            Err(AdmissionError::ResourceExhausted(
                AdmissionHistoryKind::Reservations
            ))
        );
        let replay = controller.admit("caller", first_request).unwrap();
        assert_eq!(replay, first);
        let snapshot = controller.snapshot().unwrap();
        assert_eq!(snapshot.reservations.len(), 1);
        assert_eq!(snapshot.reservations[0].state, ReservationState::Released);
        assert_eq!(snapshot.reserved[&ResourceDimension::MemoryBytes], 0);
        assert_eq!(controller.requests.len(), 1);
    }

    #[test]
    fn receipt_history_exhaustion_keeps_existing_replay_guarantees() {
        let mut controller = controller_with_limits(
            TestClock::at(0),
            CapacityObservation::Known(100),
            EnforcementStrength::Hard,
            AdmissionLimits {
                reservations: 2,
                request_receipts: 1,
            },
        );
        let first_request = request("first", 1, 10, MinimumEnforcement::Hard, 500);
        let first = controller.admit("caller", first_request.clone()).unwrap();
        let second_request = request("second", 2, 10, MinimumEnforcement::Hard, 500);
        assert_eq!(
            controller.admit("caller", second_request.clone()),
            Err(AdmissionError::ResourceExhausted(
                AdmissionHistoryKind::RequestReceipts
            ))
        );
        assert_eq!(
            controller.admit("caller", second_request),
            Err(AdmissionError::ResourceExhausted(
                AdmissionHistoryKind::RequestReceipts
            ))
        );
        assert_eq!(controller.admit("caller", first_request).unwrap(), first);
        assert_eq!(controller.requests.len(), 1);
        assert_eq!(controller.revision(), 2);
    }

    #[test]
    fn persistent_restart_replays_receipt_and_holds_lease_across_clock_epoch() {
        let dir = persistent_test_dir("restart");
        let path = dir.join("admission-v1.json");
        let original_request = request("write-1", 1, 70, MinimumEnforcement::Hard, 10);
        let receipt = {
            let mut controller = LocalAdmissionController::open_persistent(
                &path,
                TestClock::at(1_000),
                memory_enforcement(),
            )
            .unwrap();
            controller
                .update_observations(0, all_unknown_with_memory(CapacityObservation::Known(100)))
                .unwrap();
            controller
                .admit("caller", original_request.clone())
                .unwrap()
        };
        assert!(matches!(
            receipt.disposition,
            AdmissionDisposition::Granted(_)
        ));

        let mut recovered = LocalAdmissionController::open_persistent(
            &path,
            TestClock::at(3),
            memory_enforcement(),
        )
        .unwrap();
        assert_eq!(
            recovered.admit("caller", original_request.clone()).unwrap(),
            receipt
        );
        let snapshot = recovered.snapshot().unwrap();
        assert_eq!(snapshot.revision, 3);
        assert_eq!(snapshot.reserved[&ResourceDimension::MemoryBytes], 70);
        assert_eq!(
            snapshot.reservations[0].state,
            ReservationState::RecoveryHold
        );

        let denied = recovered
            .admit(
                "another-caller",
                request("write-2", 3, 40, MinimumEnforcement::Hard, 10),
            )
            .unwrap();
        assert!(matches!(
            denied.disposition,
            AdmissionDisposition::Denied(AdmissionDenial::CapacityExceeded { reserved: 70, .. })
        ));
        assert_eq!(recovered.release("caller", 4, "local-1").unwrap(), 5);
        assert_eq!(
            recovered.snapshot().unwrap().reserved[&ResourceDimension::MemoryBytes],
            0
        );
        drop(recovered);

        let reopened = crate::test_support::retry_fork_inherited_lock(
            || {
                LocalAdmissionController::open_persistent(
                    &path,
                    TestClock::at(0),
                    memory_enforcement(),
                )
            },
            |error| matches!(error, AdmissionError::Persistence(message) if message.contains("another admission controller holds the journal lock")),
        )
        .unwrap();
        assert_eq!(reopened.revision(), 5);
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn persistent_write_failure_rolls_back_admission_decision() {
        let dir = persistent_test_dir("write-failure");
        let path = dir.join("admission-v1.json");
        let mut controller = LocalAdmissionController::open_persistent(
            &path,
            TestClock::at(100),
            memory_enforcement(),
        )
        .unwrap();
        controller
            .update_observations(0, all_unknown_with_memory(CapacityObservation::Known(100)))
            .unwrap();
        fs::remove_file(&path).unwrap();
        let target = dir.join("target.json");
        fs::write(&target, b"untouched").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();

        assert!(matches!(
            controller.admit(
                "caller",
                request("request-1", 1, 10, MinimumEnforcement::Hard, 50)
            ),
            Err(AdmissionError::Persistence(_))
        ));
        assert_eq!(controller.revision(), 1);
        assert!(controller.requests.is_empty());
        assert_eq!(fs::read(&target).unwrap(), b"untouched");
        drop(controller);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn persistent_controller_is_single_writer_and_rejects_policy_mismatch() {
        let dir = persistent_test_dir("lock-policy");
        let path = dir.join("admission-v1.json");
        let controller = LocalAdmissionController::open_persistent(
            &path,
            TestClock::at(0),
            memory_enforcement(),
        )
        .unwrap();
        assert!(matches!(
            LocalAdmissionController::open_persistent(
                &path,
                TestClock::at(0),
                memory_enforcement()
            ),
            Err(AdmissionError::Persistence(_))
        ));
        drop(controller);

        let changed_policy = BTreeMap::new();
        assert!(matches!(
            LocalAdmissionController::open_persistent(&path, TestClock::at(0), changed_policy),
            Err(AdmissionError::Invalid(
                "persisted enforcement policy mismatch"
            ))
        ));
        fs::remove_dir_all(dir).unwrap();
    }
}
