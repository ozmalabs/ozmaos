//! Fail-closed capacity observations for one explicitly selected cgroup v2
//! workload root. A reading is hard-enforced only when the corresponding
//! controller is available to the root's children, enabled for its subtree,
//! and has a finite positive limit on the selected root. Unlimited host-wide
//! resources are unknown; this module does not invent an admission budget.

use crate::admission::{
    CapacityObservation, EnforcementStrength, ResourceDimension, UnknownCapacityReason,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

const MAX_CONTROL_BYTES: u64 = 4096;
const MAX_CPU_MILLI: u64 = 1_000_000;
const MAX_MEMORY_BYTES: u64 = 1_u64 << 50;
const MAX_PROCESSES: u64 = 1_000_000;
const MAX_BUDGET_CONFIG_BYTES: u64 = 4096;
const CGROUP2_SUPER_MAGIC: i64 = 0x63677270;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservationIssue {
    RootUnavailable,
    UnsafeRoot,
    MissingController,
    ControllerNotEnabled,
    MissingLimit,
    UnlimitedLimit,
    MalformedLimit,
    LimitOutOfRange,
    MalformedCpuset,
    NotCgroupV2,
    BudgetApplyFailed,
    BudgetReadbackMismatch,
    InvalidBudgetConfig,
    Stale,
}

/// Explicit local cgroup subtree ceilings. These are policy limits, not
/// hardware-derived free capacity. A separate observer must account for host
/// headroom before an operator chooses the values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CgroupResourceBudget {
    pub cpu_quota_us: u64,
    pub cpu_period_us: u64,
    pub memory_max_bytes: u64,
    pub pids_max: u64,
}

impl CgroupResourceBudget {
    pub fn validate(self) -> Result<Self, ObservationIssue> {
        if self.cpu_quota_us == 0
            || self.cpu_period_us == 0
            || self.memory_max_bytes == 0
            || self.pids_max == 0
            || self.memory_max_bytes > MAX_MEMORY_BYTES
            || self.pids_max > MAX_PROCESSES
        {
            return Err(ObservationIssue::InvalidBudgetConfig);
        }
        let milli = self
            .cpu_quota_us
            .checked_mul(1_000)
            .ok_or(ObservationIssue::InvalidBudgetConfig)?
            / self.cpu_period_us;
        if milli == 0 || milli > MAX_CPU_MILLI {
            return Err(ObservationIssue::InvalidBudgetConfig);
        }
        Ok(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceReading {
    pub capacity: CapacityObservation,
    pub enforcement: EnforcementStrength,
    pub issue: Option<ObservationIssue>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxResourceSnapshot {
    /// Monotonic timestamp supplied by the embedding Supervisor.
    pub observed_at_ms: u64,
    pub resources: BTreeMap<ResourceDimension, ResourceReading>,
}

impl LinuxResourceSnapshot {
    /// Return controller inputs, expiring the whole snapshot if the caller's
    /// monotonic time regressed or its age exceeds the configured bound.
    pub fn admission_inputs(
        &self,
        now_ms: u64,
        max_age_ms: u64,
    ) -> (
        BTreeMap<ResourceDimension, CapacityObservation>,
        BTreeMap<ResourceDimension, EnforcementStrength>,
    ) {
        let stale =
            now_ms < self.observed_at_ms || now_ms.saturating_sub(self.observed_at_ms) > max_age_ms;
        let observations = self
            .resources
            .iter()
            .map(|(dimension, reading)| {
                let value = if stale {
                    CapacityObservation::Unknown(UnknownCapacityReason::Stale)
                } else {
                    reading.capacity
                };
                (*dimension, value)
            })
            .collect();
        let enforcement = self
            .resources
            .iter()
            .map(|(dimension, reading)| {
                let value = if stale {
                    EnforcementStrength::Unsupported
                } else {
                    reading.enforcement
                };
                (*dimension, value)
            })
            .collect();
        (observations, enforcement)
    }
}

/// Reads the finite parent limits and controller delegation at `root`.
/// `expected_uid` is normally the Supervisor effective UID. The root itself
/// must be private from group/other writers; ancestor directories may be
/// root-owned or Supervisor-owned and may be sticky shared directories.
#[derive(Debug, Clone)]
pub struct CgroupV2ResourceObserver {
    root: PathBuf,
    expected_uid: u32,
    require_cgroup2_mount: bool,
}

impl CgroupV2ResourceObserver {
    pub fn new(root: impl Into<PathBuf>, expected_uid: u32) -> Self {
        Self {
            root: root.into(),
            expected_uid,
            require_cgroup2_mount: true,
        }
    }

    #[cfg(test)]
    fn for_fixture(root: impl Into<PathBuf>, expected_uid: u32) -> Self {
        Self {
            root: root.into(),
            expected_uid,
            require_cgroup2_mount: false,
        }
    }

    /// Apply a private root-owned JSON budget and report capacity only after
    /// all writes and readbacks match. Any invalid config, missing delegation,
    /// write failure, or partial update returns an all-unknown snapshot.
    pub fn apply_budget_config(
        &self,
        config_path: impl AsRef<Path>,
        now_ms: u64,
    ) -> LinuxResourceSnapshot {
        let result = load_budget_config(config_path.as_ref(), self.expected_uid)
            .and_then(CgroupResourceBudget::validate)
            .and_then(|budget| self.apply_budget(budget));
        match result {
            Ok(budget) => {
                let snapshot = self.observe(now_ms);
                if readback_matches(&snapshot, budget) {
                    snapshot
                } else {
                    unknown_snapshot(now_ms, ObservationIssue::BudgetReadbackMismatch)
                }
            }
            Err(issue) => unknown_snapshot(now_ms, issue),
        }
    }

    pub fn observe(&self, now_ms: u64) -> LinuxResourceSnapshot {
        let mut readings = empty_readings();
        if let Err(issue) = self.validate_runtime_root() {
            for reading in readings.values_mut() {
                reading.capacity = CapacityObservation::Unknown(match issue {
                    ObservationIssue::UnsafeRoot => UnknownCapacityReason::InvalidObservation,
                    _ => UnknownCapacityReason::BackendUnavailable,
                });
                reading.issue = Some(issue);
            }
            return LinuxResourceSnapshot {
                observed_at_ms: now_ms,
                resources: readings,
            };
        }

        let available = match read_tokens(&self.root.join("cgroup.controllers"), self.expected_uid)
        {
            Ok(tokens) => tokens,
            Err(issue) => {
                mark_all(&mut readings, issue);
                return LinuxResourceSnapshot {
                    observed_at_ms: now_ms,
                    resources: readings,
                };
            }
        };
        let enabled =
            match read_tokens(&self.root.join("cgroup.subtree_control"), self.expected_uid) {
                Ok(tokens) => tokens,
                Err(issue) => {
                    mark_all(&mut readings, issue);
                    return LinuxResourceSnapshot {
                        observed_at_ms: now_ms,
                        resources: readings,
                    };
                }
            };

        observe_limit(
            &self.root,
            self.expected_uid,
            &available,
            &enabled,
            LimitSpec {
                controller: "cpu",
                filename: "cpu.max",
                dimension: ResourceDimension::CpuMillis,
                parse: parse_cpu_max,
            },
            &mut readings,
        );
        observe_limit(
            &self.root,
            self.expected_uid,
            &available,
            &enabled,
            LimitSpec {
                controller: "memory",
                filename: "memory.max",
                dimension: ResourceDimension::MemoryBytes,
                parse: parse_positive,
            },
            &mut readings,
        );
        observe_limit(
            &self.root,
            self.expected_uid,
            &available,
            &enabled,
            LimitSpec {
                controller: "pids",
                filename: "pids.max",
                dimension: ResourceDimension::ProcessCount,
                parse: parse_positive,
            },
            &mut readings,
        );
        LinuxResourceSnapshot {
            observed_at_ms: now_ms,
            resources: readings,
        }
    }

    fn validate_runtime_root(&self) -> Result<(), ObservationIssue> {
        validate_root(&self.root, self.expected_uid)?;
        if self.require_cgroup2_mount && !is_cgroup2_mount(&self.root) {
            return Err(ObservationIssue::NotCgroupV2);
        }
        Ok(())
    }

    fn apply_budget(
        &self,
        budget: CgroupResourceBudget,
    ) -> Result<CgroupResourceBudget, ObservationIssue> {
        self.validate_runtime_root()?;
        let available = read_tokens(&self.root.join("cgroup.controllers"), self.expected_uid)?;
        let enabled = read_tokens(&self.root.join("cgroup.subtree_control"), self.expected_uid)?;
        for controller in ["cpu", "memory", "pids"] {
            if !available.contains(controller) {
                return Err(ObservationIssue::MissingController);
            }
            if !enabled.contains(controller) {
                return Err(ObservationIssue::ControllerNotEnabled);
            }
        }
        write_control(
            &self.root.join("cpu.max"),
            self.expected_uid,
            &format!("{} {}", budget.cpu_quota_us, budget.cpu_period_us),
        )?;
        write_control(
            &self.root.join("memory.max"),
            self.expected_uid,
            &budget.memory_max_bytes.to_string(),
        )?;
        write_control(
            &self.root.join("pids.max"),
            self.expected_uid,
            &budget.pids_max.to_string(),
        )?;
        Ok(budget)
    }
}

fn empty_readings() -> BTreeMap<ResourceDimension, ResourceReading> {
    [
        ResourceDimension::CpuMillis,
        ResourceDimension::MemoryBytes,
        ResourceDimension::ProcessCount,
        ResourceDimension::StorageBytes,
    ]
    .into_iter()
    .map(|dimension| {
        (
            dimension,
            ResourceReading {
                capacity: CapacityObservation::Unknown(UnknownCapacityReason::NotObserved),
                enforcement: EnforcementStrength::Unsupported,
                issue: Some(ObservationIssue::MissingLimit),
            },
        )
    })
    .collect()
}

fn unknown_snapshot(now_ms: u64, issue: ObservationIssue) -> LinuxResourceSnapshot {
    let mut resources = empty_readings();
    let reason = match issue {
        ObservationIssue::UnsafeRoot
        | ObservationIssue::MalformedLimit
        | ObservationIssue::LimitOutOfRange
        | ObservationIssue::MalformedCpuset
        | ObservationIssue::InvalidBudgetConfig
        | ObservationIssue::BudgetReadbackMismatch => UnknownCapacityReason::InvalidObservation,
        _ => UnknownCapacityReason::BackendUnavailable,
    };
    for reading in resources.values_mut() {
        reading.capacity = CapacityObservation::Unknown(reason);
        reading.enforcement = EnforcementStrength::Unsupported;
        reading.issue = Some(issue);
    }
    LinuxResourceSnapshot {
        observed_at_ms: now_ms,
        resources,
    }
}

fn load_budget_config(
    path: &Path,
    expected_uid: u32,
) -> Result<CgroupResourceBudget, ObservationIssue> {
    validate_config_ancestors(path, expected_uid)?;
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = options
        .open(path)
        .map_err(|_| ObservationIssue::InvalidBudgetConfig)?;
    let metadata = file
        .metadata()
        .map_err(|_| ObservationIssue::InvalidBudgetConfig)?;
    if !metadata.is_file()
        || metadata.uid() != expected_uid
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
        || metadata.len() > MAX_BUDGET_CONFIG_BYTES
    {
        return Err(ObservationIssue::InvalidBudgetConfig);
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    Read::by_ref(&mut file)
        .take(MAX_BUDGET_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ObservationIssue::InvalidBudgetConfig)?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_BUDGET_CONFIG_BYTES {
        return Err(ObservationIssue::InvalidBudgetConfig);
    }
    serde_json::from_slice(&bytes).map_err(|_| ObservationIssue::InvalidBudgetConfig)
}

fn validate_config_ancestors(path: &Path, expected_uid: u32) -> Result<(), ObservationIssue> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(ObservationIssue::InvalidBudgetConfig);
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or(ObservationIssue::InvalidBudgetConfig)?;
    let mut current = PathBuf::from("/");
    for component in parent.components() {
        match component {
            Component::RootDir => continue,
            Component::Normal(name) => current.push(name),
            _ => return Err(ObservationIssue::InvalidBudgetConfig),
        }
        let metadata =
            fs::symlink_metadata(&current).map_err(|_| ObservationIssue::InvalidBudgetConfig)?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || (metadata.uid() != expected_uid && metadata.uid() != 0)
            || (metadata.mode() & 0o022 != 0 && metadata.mode() & 0o1000 == 0)
        {
            return Err(ObservationIssue::InvalidBudgetConfig);
        }
    }
    Ok(())
}

fn write_control(path: &Path, expected_uid: u32, value: &str) -> Result<(), ObservationIssue> {
    let mut options = OpenOptions::new();
    options
        .write(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = options
        .open(path)
        .map_err(|_| ObservationIssue::BudgetApplyFailed)?;
    let metadata = file
        .metadata()
        .map_err(|_| ObservationIssue::BudgetApplyFailed)?;
    if !metadata.is_file()
        || (metadata.uid() != expected_uid && metadata.uid() != 0)
        || metadata.mode() & 0o022 != 0
        || metadata.nlink() != 1
    {
        return Err(ObservationIssue::UnsafeRoot);
    }
    file.write_all(value.as_bytes())
        .map_err(|_| ObservationIssue::BudgetApplyFailed)
}

fn readback_matches(snapshot: &LinuxResourceSnapshot, budget: CgroupResourceBudget) -> bool {
    let expected = [
        (
            ResourceDimension::CpuMillis,
            budget.cpu_quota_us.saturating_mul(1_000) / budget.cpu_period_us,
        ),
        (ResourceDimension::MemoryBytes, budget.memory_max_bytes),
        (ResourceDimension::ProcessCount, budget.pids_max),
    ];
    expected.into_iter().all(|(dimension, expected)| {
        snapshot.resources.get(&dimension).is_some_and(|reading| {
            reading.capacity == CapacityObservation::Known(expected)
                && reading.enforcement == EnforcementStrength::Hard
        })
    })
}

#[cfg(target_os = "linux")]
fn is_cgroup2_mount(path: &Path) -> bool {
    let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `path` is a nul-terminated path and `stat` points to writable
    // storage for the duration of the syscall.
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::statfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return false;
    }
    unsafe { i128::from(stat.assume_init().f_type) == i128::from(CGROUP2_SUPER_MAGIC) }
}

#[cfg(not(target_os = "linux"))]
fn is_cgroup2_mount(_path: &Path) -> bool {
    false
}

fn mark_all(readings: &mut BTreeMap<ResourceDimension, ResourceReading>, issue: ObservationIssue) {
    for reading in readings.values_mut() {
        reading.capacity = CapacityObservation::Unknown(UnknownCapacityReason::BackendUnavailable);
        reading.enforcement = EnforcementStrength::Unsupported;
        reading.issue = Some(issue);
    }
}

struct LimitSpec {
    controller: &'static str,
    filename: &'static str,
    dimension: ResourceDimension,
    parse: fn(&str) -> Result<u64, ObservationIssue>,
}

fn observe_limit(
    root: &Path,
    expected_uid: u32,
    available: &Tokens,
    enabled: &Tokens,
    spec: LimitSpec,
    readings: &mut BTreeMap<ResourceDimension, ResourceReading>,
) {
    let reading = readings
        .get_mut(&spec.dimension)
        .expect("all dimensions initialized");
    let issue = if !available.contains(spec.controller) {
        Some(ObservationIssue::MissingController)
    } else if !enabled.contains(spec.controller) {
        Some(ObservationIssue::ControllerNotEnabled)
    } else {
        match read_control(&root.join(spec.filename), expected_uid) {
            Ok(value) => match (spec.parse)(&value) {
                Ok(capacity) if in_range(spec.dimension, capacity) => {
                    reading.capacity = CapacityObservation::Known(capacity);
                    reading.enforcement = EnforcementStrength::Hard;
                    reading.issue = None;
                    return;
                }
                Ok(_) => Some(ObservationIssue::LimitOutOfRange),
                Err(issue) => Some(issue),
            },
            Err(issue) => Some(issue),
        }
    };
    let issue = issue.expect("failure branch has an issue");
    reading.capacity = CapacityObservation::Unknown(match issue {
        ObservationIssue::MissingController
        | ObservationIssue::ControllerNotEnabled
        | ObservationIssue::MissingLimit => UnknownCapacityReason::BackendUnavailable,
        _ => UnknownCapacityReason::InvalidObservation,
    });
    reading.enforcement = EnforcementStrength::Unsupported;
    reading.issue = Some(issue);
}

fn in_range(dimension: ResourceDimension, value: u64) -> bool {
    match dimension {
        ResourceDimension::CpuMillis => (1..=MAX_CPU_MILLI).contains(&value),
        ResourceDimension::MemoryBytes => (1..=MAX_MEMORY_BYTES).contains(&value),
        ResourceDimension::ProcessCount => (1..=MAX_PROCESSES).contains(&value),
        ResourceDimension::StorageBytes => false,
    }
}

fn parse_cpu_max(value: &str) -> Result<u64, ObservationIssue> {
    let mut fields = value.split_ascii_whitespace();
    let quota = fields.next().ok_or(ObservationIssue::MalformedLimit)?;
    let period = fields
        .next()
        .ok_or(ObservationIssue::MalformedLimit)?
        .parse::<u64>()
        .map_err(|_| ObservationIssue::MalformedLimit)?;
    if fields.next().is_some() || period == 0 {
        return Err(ObservationIssue::MalformedLimit);
    }
    if quota == "max" {
        return Err(ObservationIssue::UnlimitedLimit);
    }
    let quota = quota
        .parse::<u64>()
        .map_err(|_| ObservationIssue::MalformedLimit)?;
    if quota == 0 {
        return Err(ObservationIssue::MalformedLimit);
    }
    let milli = quota
        .checked_mul(1_000)
        .ok_or(ObservationIssue::LimitOutOfRange)?
        / period;
    if milli == 0 {
        return Err(ObservationIssue::LimitOutOfRange);
    }
    Ok(milli)
}

fn parse_positive(value: &str) -> Result<u64, ObservationIssue> {
    let value = value.trim();
    if value == "max" {
        return Err(ObservationIssue::UnlimitedLimit);
    }
    let parsed = value
        .parse::<u64>()
        .map_err(|_| ObservationIssue::MalformedLimit)?;
    if parsed == 0 {
        return Err(ObservationIssue::MalformedLimit);
    }
    Ok(parsed)
}

type Tokens = std::collections::BTreeSet<String>;

fn read_tokens(path: &Path, uid: u32) -> Result<Tokens, ObservationIssue> {
    let text = match read_control(path, uid) {
        Ok(text) => text,
        Err(ObservationIssue::MalformedLimit) => return Err(ObservationIssue::MissingController),
        Err(issue) => return Err(issue),
    };
    let tokens: Tokens = text
        .split_ascii_whitespace()
        .map(|token| token.trim_start_matches('+').to_owned())
        .filter(|token| !token.is_empty())
        .collect();
    if tokens.is_empty() {
        return Err(ObservationIssue::MissingController);
    }
    Ok(tokens)
}

fn validate_root(root: &Path, expected_uid: u32) -> Result<(), ObservationIssue> {
    if !root.is_absolute()
        || root
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(ObservationIssue::UnsafeRoot);
    }
    let mut current = PathBuf::from("/");
    for component in root.components() {
        match component {
            Component::RootDir => continue,
            Component::Normal(name) => current.push(name),
            _ => return Err(ObservationIssue::UnsafeRoot),
        }
        let metadata =
            fs::symlink_metadata(&current).map_err(|_| ObservationIssue::RootUnavailable)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(ObservationIssue::UnsafeRoot);
        }
        let sticky = metadata.mode() & 0o1000 != 0;
        if (metadata.uid() != expected_uid && metadata.uid() != 0 && !sticky)
            || (metadata.mode() & 0o022 != 0 && !sticky)
        {
            return Err(ObservationIssue::UnsafeRoot);
        }
    }
    let metadata = fs::symlink_metadata(root).map_err(|_| ObservationIssue::RootUnavailable)?;
    if metadata.uid() != expected_uid || metadata.mode() & 0o022 != 0 {
        return Err(ObservationIssue::UnsafeRoot);
    }
    Ok(())
}

fn read_control(path: &Path, expected_uid: u32) -> Result<String, ObservationIssue> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = options.open(path).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => ObservationIssue::MissingLimit,
        _ => ObservationIssue::RootUnavailable,
    })?;
    validate_control_metadata(&file, expected_uid)?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_CONTROL_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ObservationIssue::MalformedLimit)?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_CONTROL_BYTES {
        return Err(ObservationIssue::MalformedLimit);
    }
    String::from_utf8(bytes).map_err(|_| ObservationIssue::MalformedLimit)
}

fn validate_control_metadata(file: &File, expected_uid: u32) -> Result<(), ObservationIssue> {
    let metadata = file
        .metadata()
        .map_err(|_| ObservationIssue::RootUnavailable)?;
    if !metadata.is_file()
        || (metadata.uid() != expected_uid && metadata.uid() != 0)
        || metadata.mode() & 0o022 != 0
        || metadata.nlink() != 1
    {
        return Err(ObservationIssue::UnsafeRoot);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Fixture {
        root: PathBuf,
        config_dir: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "ozma-resource-observer-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            let config_dir = root.with_file_name(format!(
                "{}-config",
                root.file_name().unwrap().to_string_lossy()
            ));
            let _ = fs::remove_dir_all(&config_dir);
            fs::create_dir_all(&root).unwrap();
            fs::create_dir_all(&config_dir).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o700)).unwrap();
            fs::write(root.join("cgroup.controllers"), "cpu memory pids cpuset\n").unwrap();
            fs::write(root.join("cgroup.subtree_control"), "cpu memory pids\n").unwrap();
            fs::write(root.join("cpu.max"), "50000 100000\n").unwrap();
            fs::write(root.join("memory.max"), "134217728\n").unwrap();
            fs::write(root.join("pids.max"), "64\n").unwrap();
            for name in [
                "cgroup.controllers",
                "cgroup.subtree_control",
                "cpu.max",
                "memory.max",
                "pids.max",
            ] {
                fs::set_permissions(root.join(name), fs::Permissions::from_mode(0o644)).unwrap();
            }
            Self { root, config_dir }
        }

        fn observe(&self) -> LinuxResourceSnapshot {
            CgroupV2ResourceObserver::for_fixture(&self.root, unsafe { libc::geteuid() })
                .observe(100)
        }

        fn budget_config(&self, budget: CgroupResourceBudget) -> PathBuf {
            let path = self.config_dir.join("resource-budget.json");
            fs::write(&path, serde_json::to_vec(&budget).unwrap()).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            path
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
            let _ = fs::remove_dir_all(&self.config_dir);
        }
    }

    #[test]
    fn finite_delegated_limits_become_hard_enforced_observations() {
        let fixture = Fixture::new();
        let observed = fixture.observe();
        assert_eq!(
            observed.resources[&ResourceDimension::CpuMillis].capacity,
            CapacityObservation::Known(500)
        );
        assert_eq!(
            observed.resources[&ResourceDimension::MemoryBytes].capacity,
            CapacityObservation::Known(134_217_728)
        );
        assert_eq!(
            observed.resources[&ResourceDimension::ProcessCount].capacity,
            CapacityObservation::Known(64)
        );
        for dimension in [
            ResourceDimension::CpuMillis,
            ResourceDimension::MemoryBytes,
            ResourceDimension::ProcessCount,
        ] {
            assert_eq!(
                observed.resources[&dimension].enforcement,
                EnforcementStrength::Hard
            );
            assert_eq!(observed.resources[&dimension].issue, None);
        }
        assert_eq!(
            observed.resources[&ResourceDimension::StorageBytes].capacity,
            CapacityObservation::Unknown(UnknownCapacityReason::NotObserved)
        );
    }

    #[test]
    fn unavailable_or_invalid_limits_never_manufacture_capacity() {
        let fixture = Fixture::new();
        fs::write(fixture.root.join("cpu.max"), "max 100000\n").unwrap();
        fs::write(fixture.root.join("memory.max"), "not-a-number\n").unwrap();
        fs::write(fixture.root.join("pids.max"), "64\n").unwrap();
        let observed = fixture.observe();
        assert_eq!(
            observed.resources[&ResourceDimension::CpuMillis].issue,
            Some(ObservationIssue::UnlimitedLimit)
        );
        assert_eq!(
            observed.resources[&ResourceDimension::MemoryBytes].issue,
            Some(ObservationIssue::MalformedLimit)
        );
        assert_eq!(
            observed.resources[&ResourceDimension::ProcessCount].capacity,
            CapacityObservation::Known(64)
        );
        assert_eq!(
            observed.resources[&ResourceDimension::CpuMillis].enforcement,
            EnforcementStrength::Unsupported
        );
    }

    #[test]
    fn missing_or_disabled_controller_is_unsupported() {
        let fixture = Fixture::new();
        fs::write(fixture.root.join("cgroup.subtree_control"), "memory pids\n").unwrap();
        fs::write(fixture.root.join("cgroup.controllers"), "memory pids\n").unwrap();
        let observed = fixture.observe();
        assert_eq!(
            observed.resources[&ResourceDimension::CpuMillis].issue,
            Some(ObservationIssue::MissingController)
        );
        assert_eq!(
            observed.resources[&ResourceDimension::MemoryBytes].capacity,
            CapacityObservation::Known(134_217_728)
        );
    }

    #[test]
    fn unsafe_roots_and_stale_snapshots_fail_closed() {
        let fixture = Fixture::new();
        let observer = CgroupV2ResourceObserver::new(&fixture.root, unsafe { libc::geteuid() });
        let snapshot = observer.observe(100);
        let (observations, enforcement) = snapshot.admission_inputs(111, 10);
        for dimension in [
            ResourceDimension::CpuMillis,
            ResourceDimension::MemoryBytes,
            ResourceDimension::ProcessCount,
        ] {
            assert_eq!(
                observations[&dimension],
                CapacityObservation::Unknown(UnknownCapacityReason::Stale)
            );
            assert_eq!(enforcement[&dimension], EnforcementStrength::Unsupported);
        }
        let unsafe_observer =
            CgroupV2ResourceObserver::new(fixture.root.join("../escape"), unsafe {
                libc::geteuid()
            });
        let invalid = unsafe_observer.observe(200);
        assert_eq!(
            invalid.resources[&ResourceDimension::MemoryBytes].issue,
            Some(ObservationIssue::UnsafeRoot)
        );
    }

    #[test]
    fn private_budget_is_applied_and_only_matching_readback_is_hard() {
        let fixture = Fixture::new();
        let budget = CgroupResourceBudget {
            cpu_quota_us: 25_000,
            cpu_period_us: 100_000,
            memory_max_bytes: 134_217_728,
            pids_max: 64,
        };
        let config = fixture.budget_config(budget);
        let observer =
            CgroupV2ResourceObserver::for_fixture(&fixture.root, unsafe { libc::geteuid() });
        let snapshot = observer.apply_budget_config(&config, 300);
        assert_eq!(
            snapshot.resources[&ResourceDimension::CpuMillis].capacity,
            CapacityObservation::Known(250)
        );
        assert_eq!(
            snapshot.resources[&ResourceDimension::MemoryBytes].capacity,
            CapacityObservation::Known(134_217_728)
        );
        assert_eq!(
            snapshot.resources[&ResourceDimension::ProcessCount].capacity,
            CapacityObservation::Known(64)
        );
        assert_eq!(
            fs::read_to_string(fixture.root.join("cpu.max")).unwrap(),
            "25000 100000\n"
        );
    }

    #[test]
    fn invalid_or_partially_applied_budget_never_yields_admission_capacity() {
        let fixture = Fixture::new();
        let observer =
            CgroupV2ResourceObserver::for_fixture(&fixture.root, unsafe { libc::geteuid() });
        let invalid = CgroupResourceBudget {
            cpu_quota_us: 50_000,
            cpu_period_us: 100_000,
            memory_max_bytes: 0,
            pids_max: 32,
        };
        let invalid_config = fixture.budget_config(invalid);
        let snapshot = observer.apply_budget_config(&invalid_config, 400);
        for dimension in [
            ResourceDimension::CpuMillis,
            ResourceDimension::MemoryBytes,
            ResourceDimension::ProcessCount,
        ] {
            assert!(matches!(
                snapshot.resources[&dimension].capacity,
                CapacityObservation::Unknown(_)
            ));
            assert_eq!(
                snapshot.resources[&dimension].enforcement,
                EnforcementStrength::Unsupported
            );
        }
        assert_eq!(
            snapshot.resources[&ResourceDimension::CpuMillis].issue,
            Some(ObservationIssue::InvalidBudgetConfig)
        );

        let valid_config = fixture.budget_config(CgroupResourceBudget {
            cpu_quota_us: 50_000,
            cpu_period_us: 100_000,
            memory_max_bytes: 67_108_864,
            pids_max: 32,
        });
        fs::set_permissions(
            fixture.root.join("pids.max"),
            fs::Permissions::from_mode(0o666),
        )
        .unwrap();
        let partial = observer.apply_budget_config(&valid_config, 500);
        for dimension in [
            ResourceDimension::CpuMillis,
            ResourceDimension::MemoryBytes,
            ResourceDimension::ProcessCount,
        ] {
            assert!(matches!(
                partial.resources[&dimension].capacity,
                CapacityObservation::Unknown(_)
            ));
            assert_eq!(
                partial.resources[&dimension].enforcement,
                EnforcementStrength::Unsupported
            );
        }
        assert_eq!(
            partial.resources[&ResourceDimension::CpuMillis].issue,
            Some(ObservationIssue::UnsafeRoot)
        );
    }

    #[test]
    fn public_budget_config_and_writable_root_are_rejected() {
        let fixture = Fixture::new();
        let config = fixture.budget_config(CgroupResourceBudget {
            cpu_quota_us: 50_000,
            cpu_period_us: 100_000,
            memory_max_bytes: 67_108_864,
            pids_max: 32,
        });
        fs::set_permissions(&config, fs::Permissions::from_mode(0o644)).unwrap();
        let observer =
            CgroupV2ResourceObserver::for_fixture(&fixture.root, unsafe { libc::geteuid() });
        let public_config = observer.apply_budget_config(&config, 600);
        assert_eq!(
            public_config.resources[&ResourceDimension::CpuMillis].issue,
            Some(ObservationIssue::InvalidBudgetConfig)
        );

        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&fixture.root, fs::Permissions::from_mode(0o770)).unwrap();
        let writable_root = observer.apply_budget_config(&config, 700);
        assert_eq!(
            writable_root.resources[&ResourceDimension::CpuMillis].issue,
            Some(ObservationIssue::UnsafeRoot)
        );
        for dimension in [
            ResourceDimension::CpuMillis,
            ResourceDimension::MemoryBytes,
            ResourceDimension::ProcessCount,
        ] {
            assert_eq!(
                writable_root.resources[&dimension].enforcement,
                EnforcementStrength::Unsupported
            );
        }
    }
}
