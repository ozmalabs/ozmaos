//! Read-only Linux storage inventory over explicitly supplied sysfs/procfs roots.
//!
//! This module does not mount devices, open block devices, run filesystem tools,
//! issue health commands, or benchmark media. Callers choose the roots and
//! supply any `statvfs` sample separately. Tests use only checked-in fixtures.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::Path;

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
        if now_unix_ms == 0 || now_monotonic_ms == 0 {
            return Err(StoragePoolObservationError::InvalidPolicy);
        }
        let mut seen = BTreeSet::new();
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

fn valid_pool_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn valid_absolute_mountpoint(value: &str) -> bool {
    let path = Path::new(value);
    path.is_absolute()
        && path.components().all(|component| {
            matches!(
                component,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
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
    /// Device-mapper/RAID slave names, when sysfs exposes them.
    pub backed_by: Vec<String>,
    /// No absent or unsupported health attribute is interpreted as healthy.
    /// A limited sysfs state attribute, not a SMART/media-health verdict.
    pub device_state: Observation<String>,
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
/// trees. The capacity map is an explicit adapter seam for a future statvfs
/// reader; it must be keyed by decoded mountpoint. Supplying no capacity keeps
/// those fields unknown instead of estimating them from device sizes.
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
    let devices = discover_devices(
        &sysfs_root.join("block"),
        generated_at_unix_ms,
        freshness_ms,
    )?;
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
    let io_pressure =
        parse_io_pressure(pressure_text.as_deref(), generated_at_unix_ms, freshness_ms);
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
    let mut backed_by = read_dir_names(&path.join("slaves")).unwrap_or_default();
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
        device_state,
    }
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

fn parse_io_pressure(input: Option<&str>, observed_at: u64, freshness: u64) -> IoPressure {
    let parsed = input.and_then(parse_pressure_lines);
    let get = |line: &str, field: &str| {
        parsed
            .as_ref()
            .and_then(|m| m.get(&(line.to_owned(), field.to_owned())).copied())
    };
    let pressure = |line, key, unit| match get(line, key) {
        Some(value) => known(
            value,
            unit,
            EvidenceSource::Procfs,
            observed_at,
            freshness,
            "kernel-reported",
        ),
        None => unknown(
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
            result.insert((class.to_owned(), key.to_owned()), parsed);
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

fn read_bounded_optional(path: &Path) -> Option<String> {
    read_bounded(path).ok()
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
    let entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(io_error(path, error)),
    };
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
    use std::fs;
    use std::path::PathBuf;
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
    fn statvfs_provider_emits_fresh_pool_capacity_from_explicit_snapshot() {
        let snapshot = fixture_snapshot(122_000, 5_000);
        let provider = LinuxSnapshotStoragePoolProvider::new(&snapshot);
        let observations = provider
            .observe_pools(
                &[StoragePoolPolicy {
                    accounting_pool_id: "pool-data".into(),
                    mountpoint: "/data with space".into(),
                    reserved_headroom_bytes: 1000,
                    max_observation_age_ms: 2000,
                }],
                123_500,
                77,
            )
            .unwrap();
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].capacity_bytes, 4_096_000);
        assert_eq!(
            observations[0].reserved_headroom_bytes,
            4_096_000 - 819_200 + 1000
        );
        assert_eq!(observations[0].observed_at_ms, 77);
        assert_eq!(observations[0].max_age_ms, 2000);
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
                &[policy],
                122_500,
                80
            ),
            Err(StoragePoolObservationError::AmbiguousMount(_))
        ));
    }

    #[test]
    fn discovers_block_geometry_mounts_capacity_and_io_pressure_from_fixtures() {
        let (sys, proc) = fixture_roots();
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
        let partition = snapshot
            .devices
            .iter()
            .find(|d| d.name == "nvme0n1p1")
            .unwrap();
        assert_eq!(partition.parent.as_deref(), Some("nvme0n1"));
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
            Some(UnknownReason::NotCollected)
        );
        fs::remove_dir_all(sys.parent().unwrap()).unwrap();
    }
}
