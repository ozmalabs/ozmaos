//! Read-only Linux storage inventory over explicitly supplied sysfs/procfs roots.
//!
//! This module does not mount devices, open block devices, run filesystem tools,
//! issue health commands, or benchmark media. Callers choose the roots and
//! supply any `statvfs` sample separately. Tests use only checked-in fixtures.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_TEXT_BYTES: u64 = 1024 * 1024;
const MAX_ATTRIBUTE_BYTES: u64 = 4096;
const MAX_DEVICES: usize = 4096;
const MAX_MOUNTS: usize = 4096;

/// Root-selected accounting pool scope. `mountpoint` is matched against an
/// explicitly supplied mountinfo/statvfs snapshot; this type never opens it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoragePoolPolicy {
    pub accounting_pool_id: String,
    pub mountpoint: String,
    pub reserved_headroom_bytes: u64,
    pub max_observation_age_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoragePoolObservationError {
    InvalidPolicy,
    DuplicatePool(String),
    DuplicateMountpoint(String),
    DuplicateFilesystemBacking {
        first_mountpoint: String,
        duplicate_mountpoint: String,
    },
    MissingMount(String),
    AmbiguousMount(String),
    CapacityUnknown(String),
    Stale(String),
    OutOfRange(String),
}

/// Provider seam for translating explicitly collected Linux mount snapshots
/// into admission observations. Production storage quota enforcement remains
/// a separate backend requirement.
pub trait StoragePoolObservationProvider {
    fn observe_pools(
        &self,
        policies: &[StoragePoolPolicy],
        now_unix_ms: u64,
        now_monotonic_ms: u64,
    ) -> Result<Vec<crate::admission::StoragePoolObservation>, StoragePoolObservationError>;
}

/// Redacted, read-only observation summary for local diagnostics. Pool IDs are
/// root-configured accounting labels; mount paths and device identities are
/// intentionally omitted. Consumers must not use these values for admission
/// or claim enforcement: this API never implies hard quota enforcement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageCapabilitySummary {
    pub generated_at_unix_ms: u64,
    pub enforcement: StorageCapabilityEnforcement,
    pub pools: Vec<StorageCapabilityPool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageCapabilityEnforcement {
    ObserveOnly,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageCapabilityPool {
    pub accounting_pool_id: String,
    pub state: StorageCapabilityPoolState,
    /// Present only when the complete configured pool set is fresh.
    pub capacity_bytes: Option<u64>,
    /// Statvfs available bytes less configured headroom; diagnostic only and
    /// never an admission or claim-enforcement input.
    pub reported_available_bytes: Option<u64>,
    pub observed_at_unix_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageCapabilityPoolState {
    Fresh,
    Unknown,
    Stale,
}

/// Produce a redacted summary only when every configured pool yields a fresh
/// observation. Any missing, stale, partial, invalid, or duplicate observation
/// clears capacity from every pool so a partial set cannot look authoritative.
pub fn summarize_storage_capabilities(
    snapshot: &LinuxStorageSnapshot,
    policies: &[StoragePoolPolicy],
    now_unix_ms: u64,
    now_monotonic_ms: u64,
) -> StorageCapabilitySummary {
    let provider = LinuxSnapshotStoragePoolProvider::new(snapshot);
    let result = provider.observe_pools(policies, now_unix_ms, now_monotonic_ms);
    let stale = matches!(result, Err(StoragePoolObservationError::Stale(_)));
    let complete = !policies.is_empty()
        && result
            .as_ref()
            .is_ok_and(|observations| observations.len() == policies.len());
    let pools = policies
        .iter()
        .enumerate()
        .map(|(index, policy)| {
            let values = if complete {
                result
                    .as_ref()
                    .ok()
                    .and_then(|observations| observations.get(index))
            } else {
                None
            };
            let sample_time = if values.is_some() {
                snapshot
                    .mounts
                    .iter()
                    .find(|mount| mount.mountpoint == policy.mountpoint)
                    .map(|mount| mount.available_bytes.observed_at_unix_ms)
            } else {
                None
            };
            StorageCapabilityPool {
                accounting_pool_id: policy.accounting_pool_id.clone(),
                state: if values.is_some() {
                    StorageCapabilityPoolState::Fresh
                } else if stale {
                    StorageCapabilityPoolState::Stale
                } else {
                    StorageCapabilityPoolState::Unknown
                },
                capacity_bytes: values.map(|observation| observation.capacity_bytes),
                reported_available_bytes: values.map(|observation| {
                    observation.capacity_bytes - observation.reserved_headroom_bytes
                }),
                observed_at_unix_ms: sample_time,
            }
        })
        .collect();
    StorageCapabilitySummary {
        generated_at_unix_ms: now_unix_ms,
        enforcement: StorageCapabilityEnforcement::ObserveOnly,
        pools,
    }
}

/// Injectable read-only collector for configured filesystem capacity samples.
pub trait StatvfsSampleSource {
    fn sample(
        &self,
        mountpoint: &Path,
        observed_at_unix_ms: u64,
        freshness_ms: u64,
    ) -> std::io::Result<FilesystemCapacity>;
}

pub trait LinuxStorageSnapshotCollector {
    fn collect(
        &self,
        policies: &[StoragePoolPolicy],
        observed_at_unix_ms: u64,
    ) -> Result<LinuxStorageSnapshot, DiscoveryError>;
}

/// Production implementation. This only calls statvfs for the mountpoints
/// selected by trusted policy; it never opens or writes a device.
#[derive(Clone, Copy, Debug, Default)]
pub struct ReadOnlyStatvfsSampleSource;

impl StatvfsSampleSource for ReadOnlyStatvfsSampleSource {
    fn sample(
        &self,
        mountpoint: &Path,
        observed_at_unix_ms: u64,
        freshness_ms: u64,
    ) -> std::io::Result<FilesystemCapacity> {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(mountpoint.as_os_str().as_bytes()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in mountpoint")
        })?;
        let mut result = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
        // SAFETY: `path` is NUL terminated and `result` points to writable
        // storage for libc's statvfs result. This call is read-only.
        if unsafe { libc::statvfs(path.as_ptr(), result.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: statvfs returned success and initialized the result.
        let result = unsafe { result.assume_init() };
        let block_size = if result.f_frsize != 0 {
            result.f_frsize
        } else {
            result.f_bsize
        };
        let convert = |value: u128| {
            u64::try_from(value).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "statvfs value out of range",
                )
            })
        };
        Ok(FilesystemCapacity {
            observed_at_unix_ms,
            freshness_ms,
            block_size_bytes: convert(block_size as u128)?,
            total_blocks: convert(result.f_blocks as u128)?,
            free_blocks: convert(result.f_bfree as u128)?,
            available_blocks: convert(result.f_bavail as u128)?,
            total_inodes: convert(result.f_files as u128)?,
            free_inodes: convert(result.f_ffree as u128)?,
        })
    }
}

/// Injectable complete snapshot collector. Tests can provide fixture sysfs
/// and procfs trees plus a fake statvfs source; no host paths are required.
pub struct ConfiguredLinuxStorageSnapshotCollector<S> {
    sysfs_root: PathBuf,
    procfs_root: PathBuf,
    statvfs: S,
}

impl<S: StatvfsSampleSource> ConfiguredLinuxStorageSnapshotCollector<S> {
    pub fn new(
        sysfs_root: impl Into<PathBuf>,
        procfs_root: impl Into<PathBuf>,
        statvfs: S,
    ) -> Self {
        Self {
            sysfs_root: sysfs_root.into(),
            procfs_root: procfs_root.into(),
            statvfs,
        }
    }

    fn collect_snapshot(
        &self,
        policies: &[StoragePoolPolicy],
        observed_at_unix_ms: u64,
    ) -> Result<LinuxStorageSnapshot, DiscoveryError> {
        if policies.is_empty() || observed_at_unix_ms == 0 {
            return Err(DiscoveryError::InvalidRoot);
        }
        let freshness_ms = policies
            .iter()
            .map(|policy| policy.max_observation_age_ms)
            .min()
            .ok_or(DiscoveryError::InvalidRoot)?;
        let mountinfo_path = self.procfs_root.join("self/mountinfo");
        let mountinfo =
            read_bounded(&mountinfo_path).map_err(|error| io_error(&mountinfo_path, error))?;
        let mount_table = parse_mountinfo(
            &mountinfo,
            &BTreeMap::new(),
            observed_at_unix_ms,
            freshness_ms,
        )?;
        let mut freshness_by_mountpoint = BTreeMap::<String, u64>::new();
        for policy in policies {
            if !valid_pool_id(&policy.accounting_pool_id)
                || !valid_absolute_mountpoint(&policy.mountpoint)
                || policy.max_observation_age_ms == 0
            {
                return Err(DiscoveryError::InvalidRoot);
            }
            let matching_mounts = mount_table
                .iter()
                .filter(|mount| mount.mountpoint == policy.mountpoint)
                .count();
            if matching_mounts != 1 {
                return Err(DiscoveryError::InvalidRoot);
            }
            freshness_by_mountpoint
                .entry(policy.mountpoint.clone())
                .and_modify(|age| *age = (*age).min(policy.max_observation_age_ms))
                .or_insert(policy.max_observation_age_ms);
        }
        let mut capacities = BTreeMap::new();
        for (mountpoint, freshness_ms) in freshness_by_mountpoint {
            let capacity = self
                .statvfs
                .sample(Path::new(&mountpoint), observed_at_unix_ms, freshness_ms)
                .map_err(|error| DiscoveryError::Io(error.kind()))?;
            capacities.insert(mountpoint, capacity);
        }
        // Mount preflight above is deliberately completed before invoking
        // statvfs, so root policy can only sample an exact, unambiguous
        // configured mount. Finish the snapshot through the same parsers used
        // by fixture discovery: failed/unsupported sysfs attributes and I/O
        // pressure remain explicit unknown observations.
        let mut devices = discover_devices(
            &self.sysfs_root.join("block"),
            observed_at_unix_ms,
            freshness_ms,
        )?;
        let diskstats_path = self.procfs_root.join("diskstats");
        let diskstats = read_bounded_optional(&diskstats_path);
        apply_diskstats(
            &mut devices,
            diskstats.as_deref().map_err(Clone::clone),
            observed_at_unix_ms,
            freshness_ms,
        );
        let mounts = parse_mountinfo(&mountinfo, &capacities, observed_at_unix_ms, freshness_ms)?;
        let pressure_path = self.procfs_root.join("pressure/io");
        let pressure_text = read_bounded_optional(&pressure_path);
        let io_pressure = parse_io_pressure(
            pressure_text.as_deref().map_err(Clone::clone),
            observed_at_unix_ms,
            freshness_ms,
        );
        Ok(LinuxStorageSnapshot {
            generated_at_unix_ms: observed_at_unix_ms,
            freshness_ms,
            devices,
            mounts,
            io_pressure,
        })
    }
}

impl<S: StatvfsSampleSource> LinuxStorageSnapshotCollector
    for ConfiguredLinuxStorageSnapshotCollector<S>
{
    fn collect(
        &self,
        policies: &[StoragePoolPolicy],
        observed_at_unix_ms: u64,
    ) -> Result<LinuxStorageSnapshot, DiscoveryError> {
        self.collect_snapshot(policies, observed_at_unix_ms)
    }
}

pub struct LinuxSnapshotStoragePoolProvider<'a> {
    snapshot: &'a LinuxStorageSnapshot,
}

impl<'a> LinuxSnapshotStoragePoolProvider<'a> {
    pub fn new(snapshot: &'a LinuxStorageSnapshot) -> Self {
        Self { snapshot }
    }
}

impl StoragePoolObservationProvider for LinuxSnapshotStoragePoolProvider<'_> {
    fn observe_pools(
        &self,
        policies: &[StoragePoolPolicy],
        now_unix_ms: u64,
        now_monotonic_ms: u64,
    ) -> Result<Vec<crate::admission::StoragePoolObservation>, StoragePoolObservationError> {
        if now_unix_ms == 0 {
            return Err(StoragePoolObservationError::InvalidPolicy);
        }
        let mut seen = BTreeSet::new();
        let mut seen_mountpoints = BTreeSet::new();
        let mut seen_filesystem_backings = BTreeMap::<(u32, u32, String), String>::new();
        let mut observations = Vec::with_capacity(policies.len());
        for policy in policies {
            if !valid_pool_id(&policy.accounting_pool_id)
                || !valid_absolute_mountpoint(&policy.mountpoint)
                || policy.max_observation_age_ms == 0
            {
                return Err(StoragePoolObservationError::InvalidPolicy);
            }
            if !seen.insert(policy.accounting_pool_id.as_str()) {
                return Err(StoragePoolObservationError::DuplicatePool(
                    policy.accounting_pool_id.clone(),
                ));
            }
            // Two accounting IDs cannot independently claim the same
            // filesystem capacity. Doing so would let admission count one
            // physical pool more than once under aliases.
            if !seen_mountpoints.insert(policy.mountpoint.as_str()) {
                return Err(StoragePoolObservationError::DuplicateMountpoint(
                    policy.mountpoint.clone(),
                ));
            }
            let mut mounts = self
                .snapshot
                .mounts
                .iter()
                .filter(|mount| mount.mountpoint == policy.mountpoint);
            let mount = mounts.next().ok_or_else(|| {
                StoragePoolObservationError::MissingMount(policy.mountpoint.clone())
            })?;
            if mounts.next().is_some() {
                return Err(StoragePoolObservationError::AmbiguousMount(
                    policy.mountpoint.clone(),
                ));
            }
            let Some((major, minor)) = parse_major_minor(&mount.major_minor) else {
                return Err(StoragePoolObservationError::CapacityUnknown(
                    policy.mountpoint.clone(),
                ));
            };
            if mount.filesystem_type.is_empty() {
                return Err(StoragePoolObservationError::CapacityUnknown(
                    policy.mountpoint.clone(),
                ));
            }
            // Different mount paths can still expose the same superblock
            // capacity (for example a bind mount). Without an independently
            // observed quota/fencing boundary, admitting them as distinct pools
            // could count one filesystem's free space more than once.
            let backing = (major, minor, mount.filesystem_type.clone());
            if let Some(first_mountpoint) = seen_filesystem_backings.get(&backing) {
                return Err(StoragePoolObservationError::DuplicateFilesystemBacking {
                    first_mountpoint: first_mountpoint.clone(),
                    duplicate_mountpoint: policy.mountpoint.clone(),
                });
            }
            seen_filesystem_backings.insert(backing, policy.mountpoint.clone());
            let (Some(total), Some(available)) =
                (mount.total_bytes.value, mount.available_bytes.value)
            else {
                return Err(StoragePoolObservationError::CapacityUnknown(
                    policy.mountpoint.clone(),
                ));
            };
            let observation = &mount.available_bytes;
            if observation.source != EvidenceSource::Statvfs
                || mount.total_bytes.source != EvidenceSource::Statvfs
            {
                return Err(StoragePoolObservationError::CapacityUnknown(
                    policy.mountpoint.clone(),
                ));
            }
            let observed_at = observation.observed_at_unix_ms;
            if observed_at == 0
                || now_unix_ms < observed_at
                || now_unix_ms.saturating_sub(observed_at) > policy.max_observation_age_ms
                || now_unix_ms > observation.fresh_until_unix_ms
                || mount.total_bytes.observed_at_unix_ms != observed_at
                || mount.total_bytes.fresh_until_unix_ms < now_unix_ms
            {
                return Err(StoragePoolObservationError::Stale(
                    policy.mountpoint.clone(),
                ));
            }
            if total == 0 || available > total || total > (1_u64 << 50) {
                return Err(StoragePoolObservationError::OutOfRange(
                    policy.mountpoint.clone(),
                ));
            }
            let observed_headroom = total - available;
            let reserved_headroom_bytes = observed_headroom
                .checked_add(policy.reserved_headroom_bytes)
                .ok_or_else(|| {
                    StoragePoolObservationError::OutOfRange(policy.mountpoint.clone())
                })?;
            if reserved_headroom_bytes >= total {
                return Err(StoragePoolObservationError::OutOfRange(
                    policy.mountpoint.clone(),
                ));
            }
            observations.push(crate::admission::StoragePoolObservation {
                accounting_pool_id: policy.accounting_pool_id.clone(),
                capacity_bytes: total,
                reserved_headroom_bytes,
                observed_at_ms: now_monotonic_ms,
                max_age_ms: policy.max_observation_age_ms,
            });
        }
        Ok(observations)
    }
}

fn parse_major_minor(value: &str) -> Option<(u32, u32)> {
    let (major, minor) = value.split_once(':')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

fn valid_pool_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

pub(crate) fn valid_absolute_mountpoint(value: &str) -> bool {
    let path = Path::new(value);
    if !path.is_absolute()
        || !path.components().all(|component| {
            matches!(
                component,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
    {
        return false;
    }
    // Path::components collapses repeated separators and a trailing slash.
    // Require one spelling so textual policy comparisons cannot treat aliases
    // as distinct pool mappings.
    let mut canonical = String::from("/");
    for component in path.components().skip(1) {
        if canonical.len() > 1 {
            canonical.push('/');
        }
        canonical.push_str(&component.as_os_str().to_string_lossy());
    }
    canonical == value
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnknownReason {
    Missing,
    Unreadable,
    Invalid,
    Overflow,
    NotCollected,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvidenceSource {
    Sysfs,
    Procfs,
    MountTable,
    Statvfs,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation<T> {
    pub value: Option<T>,
    pub unit: &'static str,
    pub source: EvidenceSource,
    pub observed_at_unix_ms: u64,
    pub fresh_until_unix_ms: u64,
    pub confidence: &'static str,
    pub unknown_reason: Option<UnknownReason>,
}

/// Shared provenance for descriptive record fields that are read together
/// from one kernel interface. Numeric/boolean values use `Observation<T>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordEvidence {
    pub source: EvidenceSource,
    pub observed_at_unix_ms: u64,
    pub fresh_until_unix_ms: u64,
    pub confidence: &'static str,
}

impl<T> Observation<T> {
    fn known(
        value: T,
        unit: &'static str,
        source: EvidenceSource,
        observed_at_unix_ms: u64,
        freshness_ms: u64,
        confidence: &'static str,
    ) -> Self {
        Self {
            value: Some(value),
            unit,
            source,
            observed_at_unix_ms,
            fresh_until_unix_ms: observed_at_unix_ms.saturating_add(freshness_ms),
            confidence,
            unknown_reason: None,
        }
    }

    fn unknown(
        reason: UnknownReason,
        unit: &'static str,
        source: EvidenceSource,
        observed_at_unix_ms: u64,
        freshness_ms: u64,
    ) -> Self {
        Self {
            value: None,
            unit,
            source,
            observed_at_unix_ms,
            fresh_until_unix_ms: observed_at_unix_ms.saturating_add(freshness_ms),
            confidence: "unknown",
            unknown_reason: Some(reason),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockDevice {
    pub evidence: RecordEvidence,
    pub name: String,
    pub major_minor: Observation<String>,
    /// Kernel sectors are always 512 bytes, independent of logical block size.
    pub capacity_bytes: Observation<u64>,
    pub logical_block_bytes: Observation<u64>,
    pub physical_block_bytes: Observation<u64>,
    pub removable: Observation<bool>,
    pub rotational: Observation<bool>,
    pub parent: Option<String>,
    /// Device-mapper/RAID slave names, when sysfs exposes them. An empty list
    /// only means "no slaves" when `backing_topology_known` is true.
    pub backed_by: Vec<String>,
    /// False when sysfs did not permit a reliable read of the `slaves` entry.
    pub backing_topology_known: bool,
    /// No absent or unsupported health attribute is interpreted as healthy.
    /// A limited sysfs state attribute, not a SMART/media-health verdict.
    pub device_state: Observation<String>,
    /// Cumulative kernel counters from `/proc/diskstats`; one sample does not
    /// provide rates or attribute work to a particular filesystem/workload.
    pub io_counters: Observation<DiskIoCounters>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskIoCounters {
    pub reads_completed: u64,
    pub reads_merged: u64,
    pub sectors_read_512: u64,
    pub milliseconds_reading: u64,
    pub writes_completed: u64,
    pub writes_merged: u64,
    pub sectors_written_512: u64,
    pub milliseconds_writing: u64,
    pub ios_in_progress: u64,
    pub milliseconds_doing_io: u64,
    pub weighted_milliseconds_doing_io: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountRecord {
    pub evidence: RecordEvidence,
    pub mount_id: u64,
    pub parent_id: u64,
    pub major_minor: String,
    pub root: String,
    pub mountpoint: String,
    pub mount_options: Vec<String>,
    pub filesystem_type: String,
    pub source: String,
    pub super_options: Vec<String>,
    pub total_bytes: Observation<u64>,
    pub free_bytes: Observation<u64>,
    pub available_bytes: Observation<u64>,
    pub total_inodes: Observation<u64>,
    pub free_inodes: Observation<u64>,
    /// Filesystem feature capabilities are deliberately not guessed from a
    /// filesystem name or mount option.
    pub feature_capabilities: Observation<BTreeMap<String, bool>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IoPressure {
    pub some_avg10_percent: Observation<u64>,
    pub some_avg60_percent: Observation<u64>,
    pub some_avg300_percent: Observation<u64>,
    pub some_total_microseconds: Observation<u64>,
    pub full_avg10_percent: Observation<u64>,
    pub full_avg60_percent: Observation<u64>,
    pub full_avg300_percent: Observation<u64>,
    pub full_total_microseconds: Observation<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilesystemCapacity {
    /// Values are supplied by a caller's read-only `statvfs` sample. This
    /// parser never invokes statvfs on a host path itself.
    pub observed_at_unix_ms: u64,
    pub freshness_ms: u64,
    pub block_size_bytes: u64,
    pub total_blocks: u64,
    pub free_blocks: u64,
    pub available_blocks: u64,
    pub total_inodes: u64,
    pub free_inodes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxStorageSnapshot {
    pub generated_at_unix_ms: u64,
    pub freshness_ms: u64,
    pub devices: Vec<BlockDevice>,
    pub mounts: Vec<MountRecord>,
    pub io_pressure: IoPressure,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiscoveryError {
    InvalidRoot,
    Io(std::io::ErrorKind),
    MalformedMountInfo { line: usize },
}

/// Discover a bounded read-only snapshot from caller-selected sysfs/procfs
/// trees and explicit capacity samples. The capacity map must be keyed by
/// decoded mountpoint; callers that need live statvfs samples can use the
/// configured collector below. Supplying no capacity keeps those fields
/// unknown instead of estimating them from device sizes.
pub fn discover_linux_storage(
    sysfs_root: &Path,
    procfs_root: &Path,
    filesystem_capacity: &BTreeMap<String, FilesystemCapacity>,
    generated_at_unix_ms: u64,
    freshness_ms: u64,
) -> Result<LinuxStorageSnapshot, DiscoveryError> {
    if generated_at_unix_ms == 0 || freshness_ms == 0 {
        return Err(DiscoveryError::InvalidRoot);
    }
    let mut devices = discover_devices(
        &sysfs_root.join("block"),
        generated_at_unix_ms,
        freshness_ms,
    )?;
    let diskstats_path = procfs_root.join("diskstats");
    let diskstats = read_bounded_optional(&diskstats_path);
    apply_diskstats(
        &mut devices,
        diskstats.as_deref().map_err(Clone::clone),
        generated_at_unix_ms,
        freshness_ms,
    );
    let mountinfo_path = procfs_root.join("self/mountinfo");
    let mountinfo = read_bounded(&mountinfo_path).map_err(|e| io_error(&mountinfo_path, e))?;
    let mounts = parse_mountinfo(
        &mountinfo,
        filesystem_capacity,
        generated_at_unix_ms,
        freshness_ms,
    )?;
    let pressure_path = procfs_root.join("pressure/io");
    let pressure_text = read_bounded_optional(&pressure_path);
    let io_pressure = parse_io_pressure(
        pressure_text.as_deref().map_err(Clone::clone),
        generated_at_unix_ms,
        freshness_ms,
    );
    Ok(LinuxStorageSnapshot {
        generated_at_unix_ms,
        freshness_ms,
        devices,
        mounts,
        io_pressure,
    })
}

fn discover_devices(
    block_root: &Path,
    observed_at: u64,
    freshness: u64,
) -> Result<Vec<BlockDevice>, DiscoveryError> {
    let entries = fs::read_dir(block_root).map_err(|e| io_error(block_root, e))?;
    let mut roots = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| io_error(block_root, e))?;
        if fs::metadata(entry.path())
            .map_err(|e| io_error(&entry.path(), e))?
            .is_dir()
        {
            if roots.len() >= MAX_DEVICES {
                return Err(DiscoveryError::InvalidRoot);
            }
            roots.push(entry.path());
        }
    }
    roots.sort();
    let mut devices = Vec::new();
    for root in roots {
        let root_name = file_name(&root)?;
        devices.push(read_device(
            &root,
            root_name.clone(),
            None,
            observed_at,
            freshness,
        ));
        let children = fs::read_dir(&root).map_err(|e| io_error(&root, e))?;
        let mut partitions = Vec::new();
        for child in children {
            let child = child.map_err(|e| io_error(&root, e))?;
            let path = child.path();
            if fs::metadata(&path)
                .map_err(|e| io_error(&path, e))?
                .is_dir()
                && path.join("partition").is_file()
            {
                if devices.len() + partitions.len() >= MAX_DEVICES {
                    return Err(DiscoveryError::InvalidRoot);
                }
                partitions.push(path);
            }
        }
        partitions.sort();
        for partition in partitions {
            if devices.len() >= MAX_DEVICES {
                return Err(DiscoveryError::InvalidRoot);
            }
            let name = file_name(&partition)?;
            devices.push(read_device(
                &partition,
                name,
                Some(root_name.clone()),
                observed_at,
                freshness,
            ));
        }
    }
    devices.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(devices)
}

fn read_device(
    path: &Path,
    name: String,
    parent: Option<String>,
    observed_at: u64,
    freshness: u64,
) -> BlockDevice {
    let source = EvidenceSource::Sysfs;
    let sectors = read_u64(&path.join("size"));
    let capacity_bytes = match sectors {
        Ok(sectors) => sectors.checked_mul(512).map_or_else(
            || {
                unknown(
                    UnknownReason::Overflow,
                    "bytes",
                    source.clone(),
                    observed_at,
                    freshness,
                )
            },
            |value| {
                known(
                    value,
                    "bytes",
                    source.clone(),
                    observed_at,
                    freshness,
                    "kernel-reported",
                )
            },
        ),
        Err(reason) => unknown(reason, "bytes", source.clone(), observed_at, freshness),
    };
    let dev = read_text(&path.join("dev"));
    let major_minor = observation_text(dev, "major:minor", source.clone(), observed_at, freshness);
    let logical_block_bytes = observation_u64(
        read_u64(&path.join("queue/logical_block_size")),
        "bytes",
        source.clone(),
        observed_at,
        freshness,
    );
    let physical_block_bytes = observation_u64(
        read_u64(&path.join("queue/physical_block_size")),
        "bytes",
        source.clone(),
        observed_at,
        freshness,
    );
    let removable = observation_bool(
        read_u64(&path.join("removable")),
        "boolean",
        source.clone(),
        observed_at,
        freshness,
    );
    let rotational = observation_bool(
        read_u64(&path.join("queue/rotational")),
        "boolean",
        source.clone(),
        observed_at,
        freshness,
    );
    let device_state = observation_text(
        read_text(&path.join("device/state")),
        "state",
        source.clone(),
        observed_at,
        freshness,
    );
    let (mut backed_by, backing_topology_known) = match read_dir_names(&path.join("slaves")) {
        Ok(names) => (names, true),
        Err(_) => (Vec::new(), false),
    };
    backed_by.sort();
    backed_by.dedup();
    BlockDevice {
        evidence: record_evidence(EvidenceSource::Sysfs, observed_at, freshness),
        name,
        major_minor,
        capacity_bytes,
        logical_block_bytes,
        physical_block_bytes,
        removable,
        rotational,
        parent,
        backed_by,
        backing_topology_known,
        device_state,
        io_counters: unknown(
            UnknownReason::NotCollected,
            "cumulative-kernel-counters",
            EvidenceSource::Procfs,
            observed_at,
            freshness,
        ),
    }
}

fn apply_diskstats(
    devices: &mut [BlockDevice],
    input: Result<&str, UnknownReason>,
    observed_at: u64,
    freshness: u64,
) {
    let counters = match input {
        Ok(input) => parse_diskstats(input),
        Err(reason) => Err(reason),
    };
    for device in devices {
        let value = match (&device.major_minor.value, &counters) {
            (Some(major_minor), Ok(counters)) => counters
                .get(major_minor)
                .cloned()
                .ok_or(UnknownReason::NotCollected),
            (_, Err(reason)) => Err(reason.clone()),
            (None, Ok(_)) => Err(UnknownReason::NotCollected),
        };
        device.io_counters = match value {
            Ok(counters) => known(
                counters,
                "cumulative-kernel-counters",
                EvidenceSource::Procfs,
                observed_at,
                freshness,
                "kernel-reported",
            ),
            Err(reason) => unknown(
                reason,
                "cumulative-kernel-counters",
                EvidenceSource::Procfs,
                observed_at,
                freshness,
            ),
        };
    }
}

fn parse_diskstats(input: &str) -> Result<BTreeMap<String, DiskIoCounters>, UnknownReason> {
    let mut result = BTreeMap::new();
    for line in input.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if result.len() >= MAX_DEVICES {
            return Err(UnknownReason::Invalid);
        }
        let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
        if fields.len() < 14 {
            return Err(UnknownReason::Invalid);
        }
        let major = parse_counter(fields[0])?;
        let minor = parse_counter(fields[1])?;
        let name = fields[2];
        if name.is_empty() || name.len() > 128 || !name.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(UnknownReason::Invalid);
        }
        // Validate future kernel fields as counters even though this API only
        // publishes the stable first eleven fields.
        let values = fields[3..]
            .iter()
            .map(|value| parse_counter(value))
            .collect::<Result<Vec<_>, _>>()?;
        let key = format!("{major}:{minor}");
        let counters = DiskIoCounters {
            reads_completed: values[0],
            reads_merged: values[1],
            sectors_read_512: values[2],
            milliseconds_reading: values[3],
            writes_completed: values[4],
            writes_merged: values[5],
            sectors_written_512: values[6],
            milliseconds_writing: values[7],
            ios_in_progress: values[8],
            milliseconds_doing_io: values[9],
            weighted_milliseconds_doing_io: values[10],
        };
        if result.insert(key, counters).is_some() {
            return Err(UnknownReason::Invalid);
        }
    }
    if result.is_empty() {
        return Err(UnknownReason::Invalid);
    }
    Ok(result)
}

fn parse_counter(value: &str) -> Result<u64, UnknownReason> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(UnknownReason::Invalid);
    }
    value.parse().map_err(|_| UnknownReason::Overflow)
}

fn parse_mountinfo(
    input: &str,
    capacities: &BTreeMap<String, FilesystemCapacity>,
    observed_at: u64,
    freshness: u64,
) -> Result<Vec<MountRecord>, DiscoveryError> {
    let mut result = Vec::new();
    for (index, line) in input.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        if result.len() >= MAX_MOUNTS {
            return Err(DiscoveryError::MalformedMountInfo { line: index + 1 });
        }
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let separator = fields.iter().position(|field| *field == "-");
        let Some(separator) = separator else {
            return Err(DiscoveryError::MalformedMountInfo { line: index + 1 });
        };
        if separator < 6 || fields.len() < separator + 4 {
            return Err(DiscoveryError::MalformedMountInfo { line: index + 1 });
        }
        let mountpoint = decode_mount_field(fields[4])
            .ok_or(DiscoveryError::MalformedMountInfo { line: index + 1 })?;
        let source_name = decode_mount_field(fields[separator + 2])
            .ok_or(DiscoveryError::MalformedMountInfo { line: index + 1 })?;
        let mount_options = split_options(fields[5]);
        let super_options = split_options(fields[separator + 3]);
        let capacity = capacities.get(&mountpoint);
        let source = EvidenceSource::Statvfs;
        let capacity_observed_at = capacity
            .map(|item| item.observed_at_unix_ms)
            .unwrap_or(observed_at);
        let capacity_freshness = capacity.map(|item| item.freshness_ms).unwrap_or(freshness);
        let capacity_is_valid = capacity.is_some_and(|c| valid_capacity(c, observed_at));
        result.push(MountRecord {
            evidence: record_evidence(EvidenceSource::MountTable, observed_at, freshness),
            mount_id: parse_u64(fields[0])
                .ok_or(DiscoveryError::MalformedMountInfo { line: index + 1 })?,
            parent_id: parse_u64(fields[1])
                .ok_or(DiscoveryError::MalformedMountInfo { line: index + 1 })?,
            major_minor: fields[2].to_owned(),
            root: decode_mount_field(fields[3])
                .ok_or(DiscoveryError::MalformedMountInfo { line: index + 1 })?,
            mountpoint: mountpoint.clone(),
            mount_options,
            filesystem_type: fields[separator + 1].to_owned(),
            source: source_name,
            super_options,
            total_bytes: filesystem_bytes(
                capacity,
                |c| c.total_blocks,
                "bytes",
                capacity_observed_at,
                capacity_freshness,
                capacity_is_valid,
            ),
            free_bytes: filesystem_bytes(
                capacity,
                |c| c.free_blocks,
                "bytes",
                capacity_observed_at,
                capacity_freshness,
                capacity_is_valid,
            ),
            available_bytes: filesystem_bytes(
                capacity,
                |c| c.available_blocks,
                "bytes",
                capacity_observed_at,
                capacity_freshness,
                capacity_is_valid,
            ),
            total_inodes: filesystem_inodes(
                capacity,
                |c| c.total_inodes,
                "inodes",
                capacity_observed_at,
                capacity_freshness,
                capacity_is_valid,
            ),
            free_inodes: filesystem_inodes(
                capacity,
                |c| c.free_inodes,
                "inodes",
                capacity_observed_at,
                capacity_freshness,
                capacity_is_valid,
            ),
            feature_capabilities: Observation::unknown(
                if capacity.is_some() {
                    UnknownReason::NotCollected
                } else {
                    UnknownReason::Missing
                },
                "boolean map",
                source,
                observed_at,
                freshness,
            ),
        });
    }
    result.sort_by(|a, b| (a.mount_id, &a.mountpoint).cmp(&(b.mount_id, &b.mountpoint)));
    Ok(result)
}

fn parse_io_pressure(
    input: Result<&str, UnknownReason>,
    observed_at: u64,
    freshness: u64,
) -> IoPressure {
    let parsed = match input {
        Ok(input) => parse_pressure_lines(input).ok_or(UnknownReason::Invalid),
        Err(reason) => Err(reason),
    };
    let get = |line: &str, field: &str| {
        parsed
            .as_ref()
            .ok()
            .and_then(|m| m.get(&(line.to_owned(), field.to_owned())).copied())
    };
    let pressure = |line, key, unit| match (get(line, key), &parsed) {
        (Some(value), _) => known(
            value,
            unit,
            EvidenceSource::Procfs,
            observed_at,
            freshness,
            "kernel-reported",
        ),
        (None, Err(reason)) => unknown(
            reason.clone(),
            unit,
            EvidenceSource::Procfs,
            observed_at,
            freshness,
        ),
        (None, Ok(_)) => unknown(
            UnknownReason::NotCollected,
            unit,
            EvidenceSource::Procfs,
            observed_at,
            freshness,
        ),
    };
    IoPressure {
        some_avg10_percent: pressure("some", "avg10", "0.01%"),
        some_avg60_percent: pressure("some", "avg60", "0.01%"),
        some_avg300_percent: pressure("some", "avg300", "0.01%"),
        some_total_microseconds: pressure("some", "total", "microseconds"),
        full_avg10_percent: pressure("full", "avg10", "0.01%"),
        full_avg60_percent: pressure("full", "avg60", "0.01%"),
        full_avg300_percent: pressure("full", "avg300", "0.01%"),
        full_total_microseconds: pressure("full", "total", "microseconds"),
    }
}

fn parse_pressure_lines(input: &str) -> Option<BTreeMap<(String, String), u64>> {
    let mut result = BTreeMap::new();
    for line in input.lines() {
        let mut words = line.split_ascii_whitespace();
        let class = words.next()?;
        if class != "some" && class != "full" {
            continue;
        }
        for word in words {
            let (key, value) = word.split_once('=')?;
            let parsed = if key == "avg10" || key == "avg60" || key == "avg300" {
                let (whole, decimal) = value.split_once('.').unwrap_or((value, ""));
                let whole = parse_u64(whole)?;
                let fraction = match decimal.len() {
                    0 => 0,
                    1 => parse_u64(decimal)?.checked_mul(10)?,
                    2 => parse_u64(decimal)?,
                    _ => return None,
                };
                let hundredths = whole.checked_mul(100)?.checked_add(fraction)?;
                if hundredths > 10_000 {
                    return None;
                }
                hundredths
            } else {
                parse_u64(value)?
            };
            if result
                .insert((class.to_owned(), key.to_owned()), parsed)
                .is_some()
            {
                return None;
            }
        }
    }
    for class in ["some", "full"] {
        for field in ["avg10", "avg60", "avg300", "total"] {
            if !result.contains_key(&(class.to_owned(), field.to_owned())) {
                return None;
            }
        }
    }
    Some(result)
}

fn filesystem_bytes(
    capacity: Option<&FilesystemCapacity>,
    field: impl Fn(&FilesystemCapacity) -> u64,
    unit: &'static str,
    observed_at: u64,
    freshness: u64,
    capacity_is_valid: bool,
) -> Observation<u64> {
    let value = match capacity {
        None => Err(UnknownReason::Missing),
        Some(_) if !capacity_is_valid => Err(UnknownReason::Invalid),
        Some(c) => field(c)
            .checked_mul(c.block_size_bytes)
            .ok_or(UnknownReason::Overflow),
    };
    match value {
        Ok(value) => known(
            value,
            unit,
            EvidenceSource::Statvfs,
            observed_at,
            freshness,
            "filesystem-reported",
        ),
        Err(reason) => unknown(
            reason,
            unit,
            EvidenceSource::Statvfs,
            observed_at,
            freshness,
        ),
    }
}

fn filesystem_inodes(
    capacity: Option<&FilesystemCapacity>,
    field: impl Fn(&FilesystemCapacity) -> u64,
    unit: &'static str,
    observed_at: u64,
    freshness: u64,
    capacity_is_valid: bool,
) -> Observation<u64> {
    let value = match capacity {
        None => Err(UnknownReason::Missing),
        Some(_) if !capacity_is_valid => Err(UnknownReason::Invalid),
        Some(c) => Ok(field(c)),
    };
    match value {
        Ok(value) => known(
            value,
            unit,
            EvidenceSource::Statvfs,
            observed_at,
            freshness,
            "filesystem-reported",
        ),
        Err(reason) => unknown(
            reason,
            unit,
            EvidenceSource::Statvfs,
            observed_at,
            freshness,
        ),
    }
}

fn valid_capacity(c: &FilesystemCapacity, snapshot_at: u64) -> bool {
    c.observed_at_unix_ms > 0
        && c.observed_at_unix_ms <= snapshot_at
        && c.freshness_ms > 0
        && c.block_size_bytes > 0
        && c.free_blocks <= c.total_blocks
        && c.available_blocks <= c.total_blocks
        && c.free_inodes <= c.total_inodes
}

fn read_bounded(path: &Path) -> std::io::Result<String> {
    read_bounded_limit(path, MAX_TEXT_BYTES)
}

fn read_bounded_limit(path: &Path, limit: u64) -> std::io::Result<String> {
    let metadata = fs::metadata(path)?;
    if metadata.len() > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "input exceeds bound",
        ));
    }
    let mut value = String::new();
    fs::File::open(path)?
        .take(limit + 1)
        .read_to_string(&mut value)?;
    if value.len() as u64 > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "input exceeds bound",
        ));
    }
    Ok(value)
}

fn read_bounded_optional(path: &Path) -> Result<String, UnknownReason> {
    read_bounded(path).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => UnknownReason::Missing,
        std::io::ErrorKind::InvalidData => UnknownReason::Invalid,
        _ => UnknownReason::Unreadable,
    })
}

fn read_text(path: &Path) -> Result<String, UnknownReason> {
    let value = read_bounded_limit(path, MAX_ATTRIBUTE_BYTES).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            UnknownReason::Missing
        } else {
            UnknownReason::Unreadable
        }
    })?;
    let value = value.trim().to_owned();
    if value.is_empty() {
        Err(UnknownReason::Invalid)
    } else {
        Ok(value)
    }
}

fn read_u64(path: &Path) -> Result<u64, UnknownReason> {
    let value = read_text(path)?;
    parse_u64(&value).ok_or(UnknownReason::Invalid)
}

fn observation_u64(
    value: Result<u64, UnknownReason>,
    unit: &'static str,
    source: EvidenceSource,
    at: u64,
    ttl: u64,
) -> Observation<u64> {
    match value {
        Ok(value) => known(value, unit, source, at, ttl, "kernel-reported"),
        Err(reason) => unknown(reason, unit, source, at, ttl),
    }
}

fn observation_bool(
    value: Result<u64, UnknownReason>,
    unit: &'static str,
    source: EvidenceSource,
    at: u64,
    ttl: u64,
) -> Observation<bool> {
    match value {
        Ok(0) => known(false, unit, source, at, ttl, "kernel-reported"),
        Ok(1) => known(true, unit, source, at, ttl, "kernel-reported"),
        Ok(_) => unknown(UnknownReason::Invalid, unit, source, at, ttl),
        Err(reason) => unknown(reason, unit, source, at, ttl),
    }
}

fn observation_text(
    value: Result<String, UnknownReason>,
    unit: &'static str,
    source: EvidenceSource,
    at: u64,
    ttl: u64,
) -> Observation<String> {
    match value {
        Ok(value) => known(value, unit, source, at, ttl, "kernel-reported"),
        Err(reason) => unknown(reason, unit, source, at, ttl),
    }
}

fn known<T>(
    value: T,
    unit: &'static str,
    source: EvidenceSource,
    at: u64,
    ttl: u64,
    confidence: &'static str,
) -> Observation<T> {
    Observation::known(value, unit, source, at, ttl, confidence)
}

fn record_evidence(source: EvidenceSource, observed_at: u64, freshness: u64) -> RecordEvidence {
    RecordEvidence {
        source,
        observed_at_unix_ms: observed_at,
        fresh_until_unix_ms: observed_at.saturating_add(freshness),
        confidence: "kernel-reported",
    }
}

fn unknown<T>(
    reason: UnknownReason,
    unit: &'static str,
    source: EvidenceSource,
    at: u64,
    ttl: u64,
) -> Observation<T> {
    Observation::unknown(reason, unit, source, at, ttl)
}

fn split_options(value: &str) -> Vec<String> {
    let set: BTreeSet<_> = value
        .split(',')
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect();
    set.into_iter().collect()
}

fn decode_mount_field(value: &str) -> Option<String> {
    let mut output = String::new();
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let a = chars.next()?;
            let b = chars.next()?;
            let c = chars.next()?;
            let code = [a, b, c].iter().collect::<String>();
            let decoded = match code.as_str() {
                "040" => ' ',
                "011" => '\t',
                "012" => '\n',
                "134" => '\\',
                _ => return None,
            };
            output.push(decoded);
        } else {
            output.push(ch);
        }
    }
    Some(output)
}

fn parse_u64(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn file_name(path: &Path) -> Result<String, DiscoveryError> {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(str::to_owned)
        .ok_or(DiscoveryError::InvalidRoot)
}

fn read_dir_names(path: &Path) -> Result<Vec<String>, DiscoveryError> {
    let entries = fs::read_dir(path).map_err(|error| io_error(path, error))?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| io_error(path, e))?;
        if let Some(name) = entry.file_name().to_str() {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

fn io_error(path: &Path, error: std::io::Error) -> DiscoveryError {
    let _ = path;
    DiscoveryError::Io(error.kind())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::fs;
    use std::path::PathBuf;
    use std::rc::Rc;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn copy_fixture_tree(source: &Path, destination: &Path) {
        fs::create_dir_all(destination).unwrap();
        for entry in fs::read_dir(source).unwrap() {
            let entry = entry.unwrap();
            let source_path = entry.path();
            let destination_path = destination.join(entry.file_name());
            if fs::metadata(&source_path).unwrap().is_dir() {
                copy_fixture_tree(&source_path, &destination_path);
            } else {
                fs::copy(source_path, destination_path).unwrap();
            }
        }
    }

    fn fixture_roots() -> (PathBuf, PathBuf) {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "ozma-storage-fixture-{}-{unique}",
            std::process::id()
        ));
        let sys = root.join("sys");
        let proc = root.join("proc");
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/storage");
        copy_fixture_tree(&fixture.join("sys"), &sys);
        copy_fixture_tree(&fixture.join("proc"), &proc);
        (sys, proc)
    }

    fn fixture_snapshot(observed_at_unix_ms: u64, freshness_ms: u64) -> LinuxStorageSnapshot {
        let (sys, proc) = fixture_roots();
        let capacity = BTreeMap::from([(
            "/data with space".into(),
            FilesystemCapacity {
                observed_at_unix_ms,
                freshness_ms,
                block_size_bytes: 4096,
                total_blocks: 1000,
                free_blocks: 250,
                available_blocks: 200,
                total_inodes: 100,
                free_inodes: 24,
            },
        )]);
        discover_linux_storage(&sys, &proc, &capacity, observed_at_unix_ms + 1000, 5000).unwrap()
    }

    #[test]
    fn diskstats_counters_are_bound_to_major_minor_and_unknowns_are_explicit() {
        let (sys, procfs) = fixture_roots();
        let snapshot =
            discover_linux_storage(&sys, &procfs, &BTreeMap::new(), 123_000, 5_000).unwrap();
        let dm = snapshot
            .devices
            .iter()
            .find(|device| device.name == "dm-0")
            .unwrap();
        let counters = dm.io_counters.value.as_ref().unwrap();
        assert_eq!(counters.reads_completed, 200);
        assert_eq!(counters.reads_merged, 4);
        assert_eq!(counters.sectors_read_512, 500);
        assert_eq!(counters.writes_completed, 70);
        assert_eq!(counters.sectors_written_512, 800);
        assert_eq!(counters.ios_in_progress, 2);
        assert_eq!(dm.io_counters.source, EvidenceSource::Procfs);
        assert_eq!(dm.io_counters.observed_at_unix_ms, 123_000);

        let diskstats = procfs.join("diskstats");
        fs::remove_file(&diskstats).unwrap();
        let missing =
            discover_linux_storage(&sys, &procfs, &BTreeMap::new(), 124_000, 5_000).unwrap();
        assert!(missing
            .devices
            .iter()
            .all(|device| { device.io_counters.unknown_reason == Some(UnknownReason::Missing) }));

        fs::write(
            &diskstats,
            b"259 0 nvme0n1 1 not-a-counter 3 4 5 6 7 8 9 10 11\n",
        )
        .unwrap();
        let malformed =
            discover_linux_storage(&sys, &procfs, &BTreeMap::new(), 125_000, 5_000).unwrap();
        assert!(malformed
            .devices
            .iter()
            .all(|device| { device.io_counters.unknown_reason == Some(UnknownReason::Invalid) }));

        fs::write(
            &diskstats,
            concat!(
                "259 0 nvme0n1 1 2 3 4 5 6 7 8 9 10 11\n",
                "259 0 duplicate 1 2 3 4 5 6 7 8 9 10 11\n"
            ),
        )
        .unwrap();
        let duplicate =
            discover_linux_storage(&sys, &procfs, &BTreeMap::new(), 125_500, 5_000).unwrap();
        assert!(duplicate
            .devices
            .iter()
            .all(|device| { device.io_counters.unknown_reason == Some(UnknownReason::Invalid) }));

        fs::write(
            &diskstats,
            b"259 0 nvme0n1 18446744073709551616 2 3 4 5 6 7 8 9 10 11\n",
        )
        .unwrap();
        let overflow =
            discover_linux_storage(&sys, &procfs, &BTreeMap::new(), 126_000, 5_000).unwrap();
        assert!(overflow
            .devices
            .iter()
            .all(|device| { device.io_counters.unknown_reason == Some(UnknownReason::Overflow) }));

        fs::write(&diskstats, b"8 0 sda 1 2 3 4 5 6 7 8 9 10 11\n").unwrap();
        let unmatched =
            discover_linux_storage(&sys, &procfs, &BTreeMap::new(), 127_000, 5_000).unwrap();
        assert!(unmatched.devices.iter().all(|device| {
            device.io_counters.unknown_reason == Some(UnknownReason::NotCollected)
        }));
        fs::remove_dir_all(sys.parent().unwrap()).unwrap();
    }

    #[derive(Clone, Default)]
    struct FakeStatvfsSource(Rc<RefCell<Vec<PathBuf>>>);

    impl StatvfsSampleSource for FakeStatvfsSource {
        fn sample(
            &self,
            mountpoint: &Path,
            observed_at_unix_ms: u64,
            freshness_ms: u64,
        ) -> std::io::Result<FilesystemCapacity> {
            self.0.borrow_mut().push(mountpoint.to_owned());
            Ok(FilesystemCapacity {
                observed_at_unix_ms,
                freshness_ms,
                block_size_bytes: 4096,
                total_blocks: 1000,
                free_blocks: 250,
                available_blocks: 200,
                total_inodes: 100,
                free_inodes: 24,
            })
        }
    }

    fn pool_policy(mountpoint: &str) -> StoragePoolPolicy {
        StoragePoolPolicy {
            accounting_pool_id: "pool-data".into(),
            mountpoint: mountpoint.into(),
            reserved_headroom_bytes: 1024,
            max_observation_age_ms: 2000,
        }
    }

    #[test]
    fn configured_snapshot_collector_uses_fake_statvfs_after_mount_preflight() {
        let (sys, procfs) = fixture_roots();
        let fake = FakeStatvfsSource::default();
        let collector = ConfiguredLinuxStorageSnapshotCollector::new(&sys, &procfs, fake.clone());
        let snapshot = collector
            .collect(&[pool_policy("/data with space")], 123_000)
            .unwrap();
        assert_eq!(
            fake.0.borrow().as_slice(),
            &[PathBuf::from("/data with space")]
        );
        let observations = LinuxSnapshotStoragePoolProvider::new(&snapshot)
            .observe_pools(&[pool_policy("/data with space")], 123_000, 77)
            .unwrap();
        assert_eq!(observations[0].capacity_bytes, 4_096_000);
        assert_eq!(
            observations[0].reserved_headroom_bytes,
            4_096_000 - 819_200 + 1024
        );
    }

    #[test]
    fn configured_snapshot_collector_never_samples_missing_or_ambiguous_mounts() {
        let (sys, procfs) = fixture_roots();
        let fake = FakeStatvfsSource::default();
        let collector = ConfiguredLinuxStorageSnapshotCollector::new(&sys, &procfs, fake.clone());
        assert!(collector
            .collect(&[pool_policy("/not-mounted")], 123_000)
            .is_err());
        assert!(fake.0.borrow().is_empty());

        let mountinfo = procfs.join("self/mountinfo");
        let contents = fs::read_to_string(&mountinfo).unwrap();
        fs::write(
            &mountinfo,
            format!("{contents}23 1 0:43 / /data\\040with\\040space rw - ext4 /dev/other rw\\n"),
        )
        .unwrap();
        assert!(collector
            .collect(&[pool_policy("/data with space")], 123_000)
            .is_err());
        assert!(fake.0.borrow().is_empty());
    }

    #[test]
    fn configured_snapshot_collector_includes_sysfs_and_procfs_with_unknowns_preserved() {
        let (sys, procfs) = fixture_roots();
        let collector = ConfiguredLinuxStorageSnapshotCollector::new(
            &sys,
            &procfs,
            FakeStatvfsSource::default(),
        );
        let snapshot = collector
            .collect(&[pool_policy("/data with space")], 123_000)
            .unwrap();

        assert!(!snapshot.devices.is_empty());
        let device = snapshot
            .devices
            .iter()
            .find(|device| device.name == "dm-0")
            .expect("fixture block device is included");
        assert_eq!(device.capacity_bytes.value, Some(80_000 * 512));
        assert!(device.backing_topology_known);
        assert_eq!(
            device
                .io_counters
                .value
                .as_ref()
                .map(|counters| counters.sectors_read_512),
            Some(500)
        );
        assert_eq!(snapshot.io_pressure.some_avg10_percent.value, Some(125));

        let pressure = procfs.join("pressure/io");
        fs::remove_file(&pressure).unwrap();
        let snapshot = collector
            .collect(&[pool_policy("/data with space")], 124_000)
            .unwrap();
        assert_eq!(snapshot.io_pressure.some_avg10_percent.value, None);
        assert_eq!(
            snapshot.io_pressure.some_avg10_percent.unknown_reason,
            Some(UnknownReason::Missing)
        );

        fs::create_dir(&pressure).unwrap();
        let snapshot = collector
            .collect(&[pool_policy("/data with space")], 125_000)
            .unwrap();
        assert_eq!(
            snapshot.io_pressure.some_avg10_percent.unknown_reason,
            Some(UnknownReason::Unreadable)
        );
        fs::remove_dir(&pressure).unwrap();
        fs::write(&pressure, b"malformed pressure row\n").unwrap();
        let snapshot = collector
            .collect(&[pool_policy("/data with space")], 126_000)
            .unwrap();
        assert_eq!(
            snapshot.io_pressure.some_avg10_percent.unknown_reason,
            Some(UnknownReason::Invalid)
        );
        fs::write(&pressure, vec![b'x'; (MAX_TEXT_BYTES + 1) as usize]).unwrap();
        let snapshot = collector
            .collect(&[pool_policy("/data with space")], 127_000)
            .unwrap();
        assert_eq!(
            snapshot.io_pressure.some_avg10_percent.unknown_reason,
            Some(UnknownReason::Invalid)
        );
    }

    #[test]
    fn statvfs_provider_emits_fresh_pool_capacity_from_explicit_snapshot() {
        let snapshot = fixture_snapshot(122_000, 5_000);
        let policy = StoragePoolPolicy {
            accounting_pool_id: "pool-data".into(),
            mountpoint: "/data with space".into(),
            reserved_headroom_bytes: 1000,
            max_observation_age_ms: 2000,
        };
        let provider = LinuxSnapshotStoragePoolProvider::new(&snapshot);
        let observations = provider
            .observe_pools(std::slice::from_ref(&policy), 123_500, 77)
            .unwrap();
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].capacity_bytes, 4_096_000);
        assert_eq!(
            observations[0].reserved_headroom_bytes,
            4_096_000 - 819_200 + 1000
        );
        assert_eq!(observations[0].observed_at_ms, 77);
        assert_eq!(observations[0].max_age_ms, 2000);

        let summary =
            summarize_storage_capabilities(&snapshot, std::slice::from_ref(&policy), 123_500, 77);
        assert_eq!(
            summary.enforcement,
            StorageCapabilityEnforcement::ObserveOnly
        );
        assert_eq!(summary.pools[0].state, StorageCapabilityPoolState::Fresh);
        assert_eq!(summary.pools[0].capacity_bytes, Some(4_096_000));
        assert_eq!(summary.pools[0].reported_available_bytes, Some(818_200));
        assert_eq!(summary.pools[0].observed_at_unix_ms, Some(122_000));
        let rendered = format!("{summary:?}");
        assert!(!rendered.contains("/data with space"));
        assert!(!rendered.contains("259:0"));

        let stale = summarize_storage_capabilities(&snapshot, &[policy], 128_000, 77);
        assert_eq!(stale.pools[0].state, StorageCapabilityPoolState::Stale);
        assert_eq!(stale.pools[0].capacity_bytes, None);
        assert_eq!(stale.pools[0].reported_available_bytes, None);
        assert_eq!(stale.pools[0].observed_at_unix_ms, None);
    }

    #[test]
    fn storage_capability_summary_clears_every_pool_on_partial_or_missing_data() {
        let snapshot = fixture_snapshot(122_000, 5_000);
        let configured = [
            pool_policy("/data with space"),
            StoragePoolPolicy {
                accounting_pool_id: "pool-missing".into(),
                mountpoint: "/not-present".into(),
                reserved_headroom_bytes: 0,
                max_observation_age_ms: 2000,
            },
        ];
        let summary = summarize_storage_capabilities(&snapshot, &configured, 123_000, 77);
        assert!(summary
            .pools
            .iter()
            .all(|pool| pool.state == StorageCapabilityPoolState::Unknown
                && pool.capacity_bytes.is_none()
                && pool.reported_available_bytes.is_none()));
    }

    #[test]
    fn statvfs_provider_rejects_stale_unknown_or_ambiguous_pool_inputs() {
        let policy = StoragePoolPolicy {
            accounting_pool_id: "pool-data".into(),
            mountpoint: "/data with space".into(),
            reserved_headroom_bytes: 0,
            max_observation_age_ms: 1000,
        };
        let stale_snapshot = fixture_snapshot(122_000, 5000);
        assert!(matches!(
            LinuxSnapshotStoragePoolProvider::new(&stale_snapshot).observe_pools(
                std::slice::from_ref(&policy),
                123_001,
                80
            ),
            Err(StoragePoolObservationError::Stale(_))
        ));

        let unknown_snapshot = fixture_snapshot(122_000, 0);
        assert!(matches!(
            LinuxSnapshotStoragePoolProvider::new(&unknown_snapshot).observe_pools(
                std::slice::from_ref(&policy),
                122_500,
                80
            ),
            Err(StoragePoolObservationError::CapacityUnknown(_))
        ));

        let mut ambiguous_snapshot = fixture_snapshot(122_000, 5000);
        ambiguous_snapshot
            .mounts
            .push(ambiguous_snapshot.mounts[0].clone());
        assert!(matches!(
            LinuxSnapshotStoragePoolProvider::new(&ambiguous_snapshot).observe_pools(
                std::slice::from_ref(&policy),
                122_500,
                80
            ),
            Err(StoragePoolObservationError::AmbiguousMount(_))
        ));

        let mut alias = policy.clone();
        alias.accounting_pool_id = "pool-data-alias".into();
        assert!(matches!(
            LinuxSnapshotStoragePoolProvider::new(&stale_snapshot).observe_pools(
                &[policy.clone(), alias],
                122_500,
                80
            ),
            Err(StoragePoolObservationError::DuplicateMountpoint(_))
        ));

        let mut noncanonical = policy;
        noncanonical.mountpoint = "/data//with space/".into();
        assert!(matches!(
            LinuxSnapshotStoragePoolProvider::new(&stale_snapshot).observe_pools(
                &[noncanonical],
                122_500,
                80
            ),
            Err(StoragePoolObservationError::InvalidPolicy)
        ));
    }

    #[test]
    fn statvfs_provider_rejects_distinct_mount_paths_for_same_filesystem_capacity() {
        let mut snapshot = fixture_snapshot(122_000, 5_000);
        let first = snapshot
            .mounts
            .iter()
            .find(|mount| mount.mountpoint == "/data with space")
            .unwrap()
            .clone();
        let alias = snapshot
            .mounts
            .iter_mut()
            .find(|mount| mount.mountpoint == "/run")
            .unwrap();
        alias.major_minor = first.major_minor.clone();
        alias.filesystem_type = first.filesystem_type.clone();
        alias.total_bytes = first.total_bytes.clone();
        alias.available_bytes = first.available_bytes.clone();

        let policies = [
            StoragePoolPolicy {
                accounting_pool_id: "pool-data".into(),
                mountpoint: "/data with space".into(),
                reserved_headroom_bytes: 0,
                max_observation_age_ms: 5_000,
            },
            StoragePoolPolicy {
                accounting_pool_id: "pool-run".into(),
                mountpoint: "/run".into(),
                reserved_headroom_bytes: 0,
                max_observation_age_ms: 5_000,
            },
        ];
        assert_eq!(
            LinuxSnapshotStoragePoolProvider::new(&snapshot).observe_pools(&policies, 123_000, 80),
            Err(StoragePoolObservationError::DuplicateFilesystemBacking {
                first_mountpoint: "/data with space".into(),
                duplicate_mountpoint: "/run".into(),
            })
        );
    }

    #[test]
    fn discovers_block_geometry_mounts_capacity_and_io_pressure_from_fixtures() {
        let (sys, proc) = fixture_roots();
        fs::create_dir(sys.join("block/nvme0n1/slaves")).unwrap();
        fs::create_dir(sys.join("block/nvme0n1/nvme0n1p1/slaves")).unwrap();
        let mut capacity = BTreeMap::new();
        capacity.insert(
            "/data with space".into(),
            FilesystemCapacity {
                observed_at_unix_ms: 122_000,
                freshness_ms: 2_000,
                block_size_bytes: 4096,
                total_blocks: 1000,
                free_blocks: 250,
                available_blocks: 200,
                total_inodes: 100,
                free_inodes: 24,
            },
        );
        let snapshot = discover_linux_storage(&sys, &proc, &capacity, 123_000, 5_000).unwrap();
        assert_eq!(snapshot.devices.len(), 3);
        let disk = snapshot
            .devices
            .iter()
            .find(|d| d.name == "nvme0n1")
            .unwrap();
        assert_eq!(disk.evidence.source, EvidenceSource::Sysfs);
        assert_eq!(disk.evidence.fresh_until_unix_ms, 128_000);
        assert_eq!(disk.capacity_bytes.value, Some(51_200_000));
        assert_eq!(disk.logical_block_bytes.value, Some(512));
        assert_eq!(disk.physical_block_bytes.value, Some(4096));
        assert_eq!(disk.rotational.value, Some(false));
        assert_eq!(disk.device_state.value.as_deref(), Some("live"));
        assert!(disk.backing_topology_known);
        let partition = snapshot
            .devices
            .iter()
            .find(|d| d.name == "nvme0n1p1")
            .unwrap();
        assert_eq!(partition.parent.as_deref(), Some("nvme0n1"));
        assert!(partition.backed_by.is_empty());
        assert!(partition.backing_topology_known);
        assert_eq!(
            snapshot
                .devices
                .iter()
                .find(|d| d.name == "dm-0")
                .unwrap()
                .backed_by,
            vec!["nvme0n1p1"]
        );
        assert_eq!(snapshot.mounts.len(), 2);
        let mount = snapshot
            .mounts
            .iter()
            .find(|m| m.mountpoint == "/data with space")
            .unwrap();
        assert_eq!(mount.evidence.source, EvidenceSource::MountTable);
        assert_eq!(mount.evidence.observed_at_unix_ms, 123_000);
        assert_eq!(mount.filesystem_type, "ext4");
        assert!(mount.mount_options.iter().any(|item| item == "rw"));
        assert_eq!(mount.total_bytes.value, Some(4_096_000));
        assert_eq!(mount.total_bytes.observed_at_unix_ms, 122_000);
        assert_eq!(mount.total_bytes.fresh_until_unix_ms, 124_000);
        assert_eq!(mount.free_inodes.value, Some(24));
        assert_eq!(mount.feature_capabilities.value, None);
        assert_eq!(snapshot.io_pressure.some_avg10_percent.value, Some(125));
        assert_eq!(snapshot.io_pressure.some_avg10_percent.unit, "0.01%");
        assert_eq!(
            snapshot.io_pressure.full_total_microseconds.value,
            Some(700)
        );
        assert_eq!(disk.capacity_bytes.source, EvidenceSource::Sysfs);
        assert_eq!(mount.total_bytes.source, EvidenceSource::Statvfs);
        assert_eq!(disk.capacity_bytes.fresh_until_unix_ms, 128_000);
        fs::remove_dir_all(sys.parent().unwrap()).unwrap();
    }

    #[test]
    fn unreadable_block_backing_topology_is_not_reported_as_empty() {
        let (sys, _proc) = fixture_roots();
        let device_path = sys.join("block/dm-0");
        fs::remove_dir_all(device_path.join("slaves")).unwrap();
        fs::write(device_path.join("slaves"), b"not a directory").unwrap();

        let device = read_device(&device_path, "dm-0".into(), None, 123_000, 5_000);
        assert!(!device.backing_topology_known);
        assert!(device.backed_by.is_empty());

        fs::remove_dir_all(sys.parent().unwrap()).unwrap();
    }

    #[test]
    fn missing_mount_stats_and_health_remain_unknown_and_overflow_is_not_estimated() {
        let (sys, proc) = fixture_roots();
        fs::write(sys.join("block/dm-0/size"), u64::MAX.to_string()).unwrap();
        let snapshot = discover_linux_storage(&sys, &proc, &BTreeMap::new(), 1_000, 1_000).unwrap();
        let dm = snapshot.devices.iter().find(|d| d.name == "dm-0").unwrap();
        assert_eq!(dm.capacity_bytes.value, None);
        assert_eq!(
            dm.capacity_bytes.unknown_reason,
            Some(UnknownReason::Overflow)
        );
        assert_eq!(dm.device_state.value, None);
        assert_eq!(dm.device_state.unknown_reason, Some(UnknownReason::Missing));
        assert!(snapshot
            .mounts
            .iter()
            .all(|mount| mount.available_bytes.value.is_none()));
        assert!(
            snapshot
                .mounts
                .iter()
                .all(|mount| mount.feature_capabilities.unknown_reason
                    == Some(UnknownReason::Missing))
        );
        fs::remove_dir_all(sys.parent().unwrap()).unwrap();
    }

    #[test]
    fn rejects_malformed_mountinfo_and_bad_clock_parameters() {
        assert!(matches!(
            parse_mountinfo("not a mount row", &BTreeMap::new(), 1, 1),
            Err(DiscoveryError::MalformedMountInfo { line: 1 })
        ));
        let (sys, proc) = fixture_roots();
        assert_eq!(
            discover_linux_storage(&sys, &proc, &BTreeMap::new(), 0, 1),
            Err(DiscoveryError::InvalidRoot)
        );
        fs::remove_dir_all(sys.parent().unwrap()).unwrap();
    }

    #[test]
    fn invalid_statvfs_and_pressure_samples_remain_unknown() {
        let (sys, proc) = fixture_roots();
        let mut capacity = BTreeMap::new();
        capacity.insert(
            "/data with space".into(),
            FilesystemCapacity {
                observed_at_unix_ms: 900,
                freshness_ms: 500,
                block_size_bytes: 0,
                total_blocks: 100,
                free_blocks: 200,
                available_blocks: 10,
                total_inodes: 8,
                free_inodes: 9,
            },
        );
        fs::write(
            proc.join("pressure/io"),
            "some avg10=101.00 avg60=0 avg300=0 total=1\n",
        )
        .unwrap();
        let snapshot = discover_linux_storage(&sys, &proc, &capacity, 1_000, 1_000).unwrap();
        let mount = snapshot
            .mounts
            .iter()
            .find(|mount| mount.mountpoint == "/data with space")
            .unwrap();
        assert_eq!(mount.total_bytes.value, None);
        assert_eq!(
            mount.total_bytes.unknown_reason,
            Some(UnknownReason::Invalid)
        );
        assert_eq!(
            mount.free_inodes.unknown_reason,
            Some(UnknownReason::Invalid)
        );
        assert_eq!(snapshot.io_pressure.some_avg10_percent.value, None);
        assert_eq!(
            snapshot.io_pressure.some_avg10_percent.unknown_reason,
            Some(UnknownReason::Invalid)
        );
        fs::remove_dir_all(sys.parent().unwrap()).unwrap();
    }
}
