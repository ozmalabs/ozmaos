//! Focused cgroup v2 workload placement and resource control.
//!
//! This is not a sandbox: cgroups do not restrict filesystem, network, syscall,
//! or device access. A production caller must drop each workload into a unique
//! unprivileged UID with no capabilities before releasing its exec barrier.
//! The workload UID must not own or be able to write the delegated subtree.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU64, Ordering};

const UID_JOURNAL_FORMAT: u32 = 1;
const MAX_UID_JOURNAL_BYTES: u64 = 1024 * 1024;
static UID_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// CPU quota in microseconds per period.
    pub cpu_quota_us: u64,
    pub cpu_period_us: u64,
    pub memory_max_bytes: u64,
    pub pids_max: u64,
}

impl Limits {
    pub fn validate(self) -> io::Result<Self> {
        if self.cpu_quota_us == 0
            || self.cpu_period_us == 0
            || self.memory_max_bytes == 0
            || self.pids_max == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cgroup limits must be nonzero",
            ));
        }
        Ok(self)
    }
}

#[derive(Debug)]
pub struct CgroupManager {
    root: PathBuf,
    manager_uid: u32,
    root_dev: u64,
    root_ino: u64,
}

/// Provenance class for a direct child of the Ozma workload cgroup root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkloadCgroupClass {
    TrustedApp,
    NativeWorkload,
}

/// Read-only inventory of a managed workload leaf. The values are read from
/// the kernel cgroup files, never inferred from the root budget or journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadCgroupInventory {
    pub id: String,
    pub class: WorkloadCgroupClass,
    pub limits: Limits,
    pub processes: Vec<u32>,
    pub populated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkloadIdentity {
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedUidAssignments {
    format: u32,
    range_start: u32,
    range_end: u32,
    next_uid: u64,
    assignments: BTreeMap<String, u32>,
}

/// Private, single-writer, monotonic UID allocator for managed workloads.
/// Allocated IDs are never reused, including after a workload is stopped.
/// The caller must reserve this range for Ozma workloads in the image policy.
pub struct WorkloadUidAllocator {
    path: PathBuf,
    owner_uid: u32,
    state: PersistedUidAssignments,
    _lock: fs::File,
}

impl WorkloadUidAllocator {
    /// Open an allocator backed by an already-created private directory.
    /// A range overlapping UID 0 or the conventional nobody UID is rejected.
    pub fn open(
        path: impl Into<PathBuf>,
        range_start: u32,
        range_end: u32,
        owner_uid: u32,
    ) -> io::Result<Self> {
        if range_start < 10_000
            || range_end < range_start
            || range_end == u32::MAX
            || (range_start..=range_end).contains(&65_534)
            || range_end as u64 - range_start as u64 > 65_535
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "workload UID range must be a reserved, bounded non-system range",
            ));
        }
        let path = path.into();
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let parent_md = fs::symlink_metadata(parent)?;
        if !parent_md.is_dir()
            || parent_md.file_type().is_symlink()
            || parent_md.uid() != owner_uid
            || parent_md.mode() & 0o077 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "UID allocator parent must be an owned private directory",
            ));
        }
        let lock_path = path.with_extension("uid-lock");
        let mut lock_options = OpenOptions::new();
        lock_options
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        let lock = lock_options.open(lock_path)?;
        let lock_md = lock.metadata()?;
        if !lock_md.is_file() || lock_md.uid() != owner_uid || lock_md.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "UID allocator lock must be an owned private file",
            ));
        }
        // SAFETY: lock owns a live descriptor; flock receives no pointer arguments.
        if unsafe {
            libc::flock(
                std::os::fd::AsRawFd::as_raw_fd(&lock),
                libc::LOCK_EX | libc::LOCK_NB,
            )
        } != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "another UID allocator writer is active",
            ));
        }

        let state = match open_uid_journal(&path, owner_uid) {
            Ok(file) => {
                let metadata = file.metadata()?;
                if metadata.len() > MAX_UID_JOURNAL_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "UID journal too large",
                    ));
                }
                let mut bytes = Vec::with_capacity(metadata.len() as usize);
                file.take(MAX_UID_JOURNAL_BYTES + 1)
                    .read_to_end(&mut bytes)?;
                let state: PersistedUidAssignments =
                    serde_json::from_slice(&bytes).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "UID journal corrupt")
                    })?;
                validate_uid_state(&state, range_start, range_end)?;
                for uid in state.assignments.values() {
                    if account_id_exists("/etc/passwd", *uid)?
                        || account_id_exists("/etc/group", *uid)?
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "allocated workload UID/GID now conflicts with a local account or group",
                        ));
                    }
                }
                state
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => PersistedUidAssignments {
                format: UID_JOURNAL_FORMAT,
                range_start,
                range_end,
                next_uid: range_start as u64,
                assignments: BTreeMap::new(),
            },
            Err(error) => return Err(error),
        };
        let allocator = Self {
            path,
            owner_uid,
            state,
            _lock: lock,
        };
        if !allocator.path.exists() {
            allocator.persist(&allocator.state)?;
        }
        Ok(allocator)
    }

    /// Return a stable unique identity for this workload. IDs are reserved
    /// durably before they are returned and are never recycled.
    pub fn allocate(&mut self, workload_id: &str) -> io::Result<WorkloadIdentity> {
        if workload_id.is_empty()
            || workload_id.len() > 128
            || !workload_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid workload ID",
            ));
        }
        if let Some(uid) = self.state.assignments.get(workload_id) {
            return Ok(WorkloadIdentity {
                uid: *uid,
                gid: *uid,
            });
        }
        let mut candidate = self.state.next_uid;
        while candidate <= self.state.range_end as u64 {
            let uid = candidate as u32;
            if uid != 65_534
                && !account_id_exists("/etc/passwd", uid)?
                && !account_id_exists("/etc/group", uid)?
            {
                let mut next = self.state.clone();
                next.assignments.insert(workload_id.to_owned(), uid);
                next.next_uid = candidate + 1;
                self.persist(&next)?;
                self.state = next;
                return Ok(WorkloadIdentity { uid, gid: uid });
            }
            candidate += 1;
        }
        Err(io::Error::other("reserved workload UID range exhausted"))
    }

    fn persist(&self, state: &PersistedUidAssignments) -> io::Result<()> {
        let bytes = serde_json::to_vec(state)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "UID journal serialization"))?;
        if bytes.len() as u64 > MAX_UID_JOURNAL_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "UID journal full",
            ));
        }
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        let sequence = UID_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = parent.join(format!(".ozma-uid-{}-{sequence}.tmp", std::process::id()));
        let mut options = OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        let result = (|| -> io::Result<()> {
            let mut file = options.open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temporary, &self.path)?;
            fs::File::open(parent)?.sync_all()?;
            let metadata = fs::metadata(&self.path)?;
            if metadata.uid() != self.owner_uid || metadata.mode() & 0o077 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "unsafe UID journal",
                ));
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(temporary);
        }
        result
    }
}

impl CgroupManager {
    /// Inventory every direct child leaf under the dedicated workload root.
    /// Unknown names, foreign entries, malformed control files, and missing
    /// hard limits fail the whole scan so callers cannot promote uncertain
    /// capacity. This does not treat a parent's configured budget as free
    /// capacity; it reports only validated child usage and limits.
    pub fn workload_inventory(&self) -> io::Result<Vec<WorkloadCgroupInventory>> {
        let metadata = fs::symlink_metadata(&self.root)?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != self.manager_uid
            || metadata.mode() & 0o022 != 0
            || metadata.dev() != self.root_dev
            || metadata.ino() != self.root_ino
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "workload cgroup root changed ownership or mode",
            ));
        }

        let mut inventory = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let name = entry.file_name();
            let bytes = name.as_bytes();
            let entry_type = entry.file_type()?;
            if entry_type.is_file() {
                // cgroupfs exposes controller and event files alongside the
                // direct child directories; they are not workload owners.
                continue;
            }
            if entry_type.is_symlink() || !entry_type.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "linked or non-directory entry in workload cgroup root",
                ));
            }
            let class = if valid_hex_leaf(bytes, b"app-") {
                WorkloadCgroupClass::TrustedApp
            } else if valid_hex_leaf(bytes, b"w-") {
                WorkloadCgroupClass::NativeWorkload
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unknown or foreign child in workload cgroup root",
                ));
            };
            let id = String::from_utf8(bytes.to_vec()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 workload cgroup name")
            })?;
            let path = self.root.join(&id);
            let child_md = fs::symlink_metadata(&path)?;
            if !child_md.is_dir()
                || child_md.file_type().is_symlink()
                || child_md.uid() != self.manager_uid
                || child_md.mode() & 0o022 != 0
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "workload cgroup is not a private manager-owned directory",
                ));
            }
            for child_entry in fs::read_dir(&path)? {
                let child_entry = child_entry?;
                let kind = child_entry.file_type()?;
                if kind.is_dir() || kind.is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "nested or linked child in workload cgroup leaf",
                    ));
                }
            }
            let limits = read_hard_limits(&path)?;
            let processes = fs::read_to_string(path.join("cgroup.procs"))?
                .lines()
                .map(|line| parse_nonzero_u32(line, "invalid PID in workload cgroup"))
                .collect::<io::Result<Vec<_>>>()?;
            let events = fs::read_to_string(path.join("cgroup.events"))?;
            let populated = parse_cgroup_populated(&events)?;
            inventory.push(WorkloadCgroupInventory {
                id,
                class,
                limits,
                processes,
                populated,
            });
        }
        inventory.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(inventory)
    }

    /// Open an already delegated, private subtree with cpu/memory/pids enabled.
    /// The root must be owned by the manager UID and not group/world writable.
    pub fn open_delegated(root: impl AsRef<Path>, manager_uid: u32) -> io::Result<Self> {
        let root = root.as_ref();
        #[cfg(not(test))]
        ensure_cgroup2(root)?;
        let md = fs::symlink_metadata(root)?;
        if !md.is_dir()
            || md.file_type().is_symlink()
            || md.uid() != manager_uid
            || md.mode() & 0o022 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "delegated cgroup root ownership/mode invalid",
            ));
        }
        let controllers = read_trim(root.join("cgroup.controllers"))?;
        for c in ["cpu", "memory", "pids"] {
            if !controllers.split_whitespace().any(|x| x == c) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("cgroup controller unavailable: {c}"),
                ));
            }
        }
        for file in ["cgroup.procs", "cgroup.subtree_control"] {
            if !root.join(file).exists() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("missing cgroup file {file}"),
                ));
            }
        }
        if !root.join("cgroup.kill").exists() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "cgroup.kill unavailable; descendant cleanup cannot be guaranteed",
            ));
        }
        Ok(Self {
            root: root.to_path_buf(),
            manager_uid,
            root_dev: md.dev(),
            root_ino: md.ino(),
        })
    }

    /// Stable kernel identity for serializing owners of this delegated root.
    /// Path aliases to the same cgroup directory return the same identity.
    pub(crate) fn owner_lock_identity(&self) -> (u64, u64) {
        (self.root_dev, self.root_ino)
    }

    /// Create a workload cgroup and apply hard resource limits before launch.
    pub fn create(&self, workload_id: &str, limits: Limits) -> io::Result<WorkloadCgroup> {
        limits.validate()?;
        if workload_id.is_empty()
            || workload_id.len() > 80
            || !workload_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid workload cgroup ID",
            ));
        }
        let path = self.root.join(workload_id);
        fs::create_dir(&path)?;
        #[cfg(test)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
            for file in [
                "cpu.max",
                "memory.max",
                "pids.max",
                "cgroup.kill",
                "cgroup.procs",
            ] {
                fs::write(path.join(file), "").inspect_err(|_| {
                    let _ = fs::remove_dir_all(&path);
                })?;
            }
        }
        let result = (|| {
            write_control(
                &path.join("cpu.max"),
                &format!("{} {}", limits.cpu_quota_us, limits.cpu_period_us),
            )?;
            write_control(
                &path.join("memory.max"),
                &limits.memory_max_bytes.to_string(),
            )?;
            write_control(&path.join("pids.max"), &limits.pids_max.to_string())?;
            if !path.join("cgroup.kill").exists() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "cgroup.kill unavailable; refusing descendant cleanup guarantee",
                ));
            }
            let md = fs::metadata(&path)?;
            if md.uid() != self.manager_uid || md.mode() & 0o022 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "workload cgroup writable by group/world",
                ));
            }
            Ok(())
        })();
        if let Err(e) = result {
            let _ = fs::remove_dir(&path);
            return Err(e);
        }
        Ok(WorkloadCgroup { path })
    }

    /// Reopen an existing private workload leaf without changing its
    /// membership. This is reserved for same-owner recovery after the old
    /// backend's single-writer lock has been acquired and the caller has
    /// verified the journaled process identity.
    pub fn open_existing(&self, workload_id: &str) -> io::Result<WorkloadCgroup> {
        if workload_id.is_empty()
            || workload_id.len() > 80
            || !workload_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid workload cgroup ID",
            ));
        }
        let path = self.root.join(workload_id);
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != self.manager_uid
            || metadata.mode() & 0o022 != 0
            || !path.join("cgroup.procs").is_file()
            || !path.join("cgroup.events").is_file()
            || !path.join("cgroup.kill").is_file()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsafe workload cgroup",
            ));
        }
        Ok(WorkloadCgroup { path })
    }
}

/// Bootstrap for a PID1 init process. Must run before starting workloads:
/// move PID1 out of the cgroup v2 root (root cgroups cannot enable controllers
/// while containing processes), enable controllers, then create private roots.
/// `system` and `workloads` are created beneath root; workloads must only be
/// delegated to the trusted manager, never to workload UIDs.
pub fn bootstrap_pid1(
    root: impl AsRef<Path>,
    system: &str,
    workloads: &str,
) -> io::Result<PathBuf> {
    let root = root.as_ref();
    let pid = std::process::id();
    let system_path = root.join(system);
    let workloads_path = root.join(workloads);
    if system == workloads || !safe_child_name(system) || !safe_child_name(workloads) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bootstrap names must be distinct direct children",
        ));
    }
    #[cfg(not(test))]
    ensure_cgroup2(root)?;
    fs::create_dir_all(&system_path)?;
    write_control(&system_path.join("cgroup.procs"), &pid.to_string())?;
    fs::create_dir_all(&workloads_path)?;
    let controllers = read_trim(root.join("cgroup.controllers"))?;
    let mut enable = Vec::new();
    for c in ["cpu", "memory", "pids"] {
        if controllers.split_whitespace().any(|x| x == c) {
            enable.push(format!("+{c}"));
        } else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("controller unavailable: {c}"),
            ));
        }
    }
    write_control(&root.join("cgroup.subtree_control"), &enable.join(" "))?;
    write_control(
        &workloads_path.join("cgroup.subtree_control"),
        &enable.join(" "),
    )?;
    Ok(workloads_path)
}

#[derive(Debug)]
pub struct WorkloadCgroup {
    path: PathBuf,
}

impl WorkloadCgroup {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Kill all members (including descendants), then reap the direct child.
    /// Requires cgroup.kill, so this API fails closed when it is absent.
    pub fn kill_and_reap(&self, child: &mut Child) -> io::Result<std::process::ExitStatus> {
        self.kill_and_reap_timeout(child, std::time::Duration::from_secs(5))
    }

    pub fn kill_and_reap_timeout(
        &self,
        child: &mut Child,
        timeout: std::time::Duration,
    ) -> io::Result<std::process::ExitStatus> {
        let deadline = std::time::Instant::now() + timeout;
        write_control(&self.path.join("cgroup.kill"), "1")?;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "workload leader did not exit after cgroup.kill",
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        self.wait_empty(deadline.saturating_duration_since(std::time::Instant::now()))?;
        Ok(status)
    }

    pub fn kill_members_and_wait(&self, timeout: std::time::Duration) -> io::Result<()> {
        if self.is_populated()? {
            write_control(&self.path.join("cgroup.kill"), "1")?;
        }
        self.wait_empty(timeout)
    }

    pub fn is_populated(&self) -> io::Result<bool> {
        let events = read_trim(self.path.join("cgroup.events"))?;
        events
            .lines()
            .find_map(|line| line.trim().strip_prefix("populated "))
            .map(|value| value != "0")
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "missing cgroup populated event")
            })
    }

    /// Return the direct members currently listed by the kernel. A caller
    /// must still bind each PID to a pidfd and process-start identity.
    pub fn process_ids(&self) -> io::Result<Vec<u32>> {
        read_trim(self.path.join("cgroup.procs"))?
            .lines()
            .map(|line| {
                line.parse::<u32>()
                    .ok()
                    .filter(|pid| *pid != 0)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid cgroup PID"))
            })
            .collect()
    }

    pub fn wait_empty(&self, timeout: std::time::Duration) -> io::Result<()> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if !self.is_populated()? {
                return Ok(());
            }
            if std::time::Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "cgroup remained populated after kill",
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    pub fn remove_if_empty(self) -> io::Result<()> {
        self.remove_if_empty_in_place()
    }

    /// Remove the cgroup path while retaining this handle if removal fails.
    /// Recovery owners use this form so an I/O failure cannot drop their last
    /// reference to a still-existing cgroup.
    pub fn remove_if_empty_in_place(&self) -> io::Result<()> {
        if self.is_populated()? {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "refusing to remove populated workload cgroup",
            ));
        }
        #[cfg(test)]
        for file in [
            "cpu.max",
            "memory.max",
            "pids.max",
            "cgroup.kill",
            "cgroup.procs",
            "cgroup.events",
            "cgroup.controllers",
        ] {
            match fs::remove_file(self.path.join(file)) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        fs::remove_dir(&self.path)
    }

    /// Write the child PID before allowing it past the pre-exec barrier.
    pub fn place_and_release(&self, child: &Child, barrier: ChildStartBarrier) -> io::Result<()> {
        self.place_pid_and_release(child.id(), barrier)
    }

    /// Place a child while its pre-exec barrier is still held. Callers can
    /// durably record the child identity before invoking `barrier.release`.
    pub fn place_pid(&self, child_pid: u32) -> io::Result<()> {
        if child_pid == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "child PID must be nonzero",
            ));
        }
        write_control(&self.path.join("cgroup.procs"), &child_pid.to_string())
    }

    /// Place a PID reported from a trusted pre-exec hook, then release its
    /// barrier. This supports launch APIs whose spawn call waits for exec and
    /// therefore cannot return a `Child` handle until the barrier is released.
    pub fn place_pid_and_release(
        &self,
        child_pid: u32,
        barrier: ChildStartBarrier,
    ) -> io::Result<()> {
        self.place_pid(child_pid)?;
        barrier.release()
    }
}

impl CgroupManager {
    /// Recover every stale trusted-app leaf in this dedicated workload root.
    /// Only exact `app-` plus 32 lowercase hexadecimal launch IDs are
    /// accepted. Any malformed matching entry or cleanup uncertainty fails
    /// the whole recovery so callers cannot start an app-enabled runtime.
    pub fn cleanup_stale_app_workloads(
        &self,
        timeout: std::time::Duration,
    ) -> io::Result<Vec<(String, Vec<u32>)>> {
        let stale = self.stale_app_workloads()?;
        for (name, _) in &stale {
            self.cleanup_stale(name, timeout)?;
        }
        Ok(stale)
    }

    /// Enumerate app cgroups and their process IDs without changing them.
    /// Callers should revoke matching broker bindings before invoking cleanup.
    pub fn stale_app_workloads(&self) -> io::Result<Vec<(String, Vec<u32>)>> {
        let metadata = fs::symlink_metadata(&self.root)?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != self.manager_uid
            || metadata.mode() & 0o022 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "trusted-app cgroup root changed ownership or mode",
            ));
        }
        let mut names = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let name = entry.file_name();
            let bytes = name.as_bytes();
            if !bytes.starts_with(b"app-") {
                continue;
            }
            let suffix = &bytes[4..];
            if suffix.len() != 32
                || !suffix
                    .iter()
                    .copied()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed trusted-app cgroup name",
                ));
            }
            // The accepted alphabet is ASCII, so this conversion cannot fail.
            names.push(String::from_utf8(bytes.to_vec()).expect("validated ASCII cgroup name"));
        }
        names.sort();
        let mut stale = Vec::with_capacity(names.len());
        for name in &names {
            let cgroup_path = self.root.join(name);
            let cgroup_metadata = fs::symlink_metadata(&cgroup_path)?;
            if !cgroup_metadata.is_dir()
                || cgroup_metadata.file_type().is_symlink()
                || cgroup_metadata.uid() != self.manager_uid
                || cgroup_metadata.mode() & 0o022 != 0
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "stale trusted-app cgroup is not a private manager-owned directory",
                ));
            }
            let processes = fs::read_to_string(self.root.join(name).join("cgroup.procs"))?
                .lines()
                .map(|line| {
                    line.parse::<u32>()
                        .ok()
                        .filter(|pid| *pid != 0)
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid PID in stale trusted-app cgroup",
                            )
                        })
                })
                .collect::<io::Result<Vec<_>>>()?;
            stale.push((name.clone(), processes));
        }
        Ok(stale)
    }

    /// Clean a previously managed cgroup after restart. It is killed only
    /// inside this private delegated subtree and the directory is removed only
    /// after the kernel confirms `populated 0`.
    pub fn cleanup_stale(&self, workload_id: &str, timeout: std::time::Duration) -> io::Result<()> {
        if workload_id.is_empty()
            || workload_id.len() > 80
            || !workload_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid workload cgroup ID",
            ));
        }
        let path = self.root.join(workload_id);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
            Ok(metadata)
                if !metadata.is_dir()
                    || metadata.file_type().is_symlink()
                    || metadata.uid() != self.manager_uid
                    || metadata.mode() & 0o022 != 0 =>
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "workload cgroup is not a real directory",
                ));
            }
            Ok(_) => {}
        }
        let cgroup = WorkloadCgroup { path };
        cgroup.kill_members_and_wait(timeout)?;
        cgroup.remove_if_empty()
    }
}

/// A pipe-based child gate. Install with `install` before spawn; its pre_exec
/// hook only performs async-signal-safe read/close operations. Parent must
/// place the stopped child in its cgroup before calling `release`.
#[derive(Debug)]
pub struct ChildStartBarrier {
    read_fd: RawFd,
    write_fd: RawFd,
}

impl ChildStartBarrier {
    pub fn new() -> io::Result<Self> {
        let mut fds = [-1; 2];
        // SAFETY: valid two-element output buffer; descriptors are owned below.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            read_fd: fds[0],
            write_fd: fds[1],
        })
    }

    pub fn install(&self, command: &mut Command) {
        let r = self.read_fd;
        let w = self.write_fd;
        // SAFETY: closure uses only close/read and the captured raw descriptors.
        unsafe {
            command.pre_exec(move || {
                libc::close(w);
                let mut byte = 0u8;
                let n = libc::read(r, &mut byte as *mut u8 as *mut libc::c_void, 1);
                libc::close(r);
                if n == 1 {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "cgroup start barrier closed",
                    ))
                }
            });
        }
    }

    pub fn release(mut self) -> io::Result<()> {
        // Closing parent's read end leaves the child blocked until this byte.
        // SAFETY: descriptor belongs to self and is closed exactly once.
        unsafe {
            libc::close(self.read_fd);
        }
        self.read_fd = -1;
        let write_fd = self.write_fd;
        self.write_fd = -1;
        let mut f = unsafe { std::fs::File::from_raw_fd(write_fd) };
        f.write_all(&[1])?;
        drop(f);
        Ok(())
    }
}

impl Drop for ChildStartBarrier {
    fn drop(&mut self) {
        // SAFETY: descriptors were created by pipe2 and are owned by this object.
        unsafe {
            if self.read_fd >= 0 {
                libc::close(self.read_fd);
            }
            if self.write_fd >= 0 {
                libc::close(self.write_fd);
            }
        }
    }
}

use std::os::fd::FromRawFd;
fn read_trim(path: PathBuf) -> io::Result<String> {
    let mut s = String::new();
    OpenOptions::new()
        .read(true)
        .open(path)?
        .read_to_string(&mut s)?;
    Ok(s.trim().to_string())
}

fn open_uid_journal(path: &Path, owner_uid: u32) -> io::Result<fs::File> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != owner_uid || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "UID journal must be an owned private regular file",
        ));
    }
    Ok(file)
}

fn validate_uid_state(
    state: &PersistedUidAssignments,
    range_start: u32,
    range_end: u32,
) -> io::Result<()> {
    if state.format != UID_JOURNAL_FORMAT
        || state.range_start != range_start
        || state.range_end != range_end
        || state.next_uid < range_start as u64
        || state.next_uid > range_end as u64 + 1
        || state.assignments.len() > (range_end as u64 - range_start as u64 + 1) as usize
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "UID journal state invalid",
        ));
    }
    let mut allocated = std::collections::BTreeSet::new();
    for (workload_id, uid) in &state.assignments {
        if workload_id.is_empty()
            || workload_id.len() > 128
            || !workload_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
            || *uid < range_start
            || *uid > range_end
            || *uid == 65_534
            || *uid as u64 >= state.next_uid
            || !allocated.insert(*uid)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "UID journal assignment invalid",
            ));
        }
    }
    Ok(())
}

/// The appliance's local passwd and group databases must be authoritative for
/// the reserved workload range. Sites with external NSS providers must reserve
/// their configured UID/GID range out-of-band and must not use this allocator.
fn account_id_exists(path: &str, id: u32) -> io::Result<bool> {
    let database = fs::read_to_string(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "local account database unavailable",
            )
        } else {
            error
        }
    })?;
    for line in database
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let mut fields = line.split(':');
        let _name = fields.next();
        let _password = fields.next();
        let id_field = fields.next().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "malformed local account record")
        })?;
        let configured_id = id_field.parse::<u32>().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid ID in local account record",
            )
        })?;
        if configured_id == id {
            return Ok(true);
        }
    }
    Ok(false)
}
fn write_control(path: &Path, value: &str) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)?;
    f.write_all(value.as_bytes())
}

fn safe_child_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn valid_hex_leaf(name: &[u8], prefix: &[u8]) -> bool {
    let Some(suffix) = name.strip_prefix(prefix) else {
        return false;
    };
    suffix.len() == 32
        && suffix
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
}

fn parse_nonzero_u32(value: &str, message: &'static str) -> io::Result<u32> {
    value
        .parse::<u32>()
        .ok()
        .filter(|value| *value != 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, message))
}

fn read_hard_limits(path: &Path) -> io::Result<Limits> {
    let cpu = fs::read_to_string(path.join("cpu.max"))?;
    let mut cpu_fields = cpu.split_whitespace();
    let cpu_quota_us = cpu_fields
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "CPU quota is not hard"))?;
    let cpu_period_us = cpu_fields
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid CPU period"))?;
    if cpu_fields.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed CPU limit",
        ));
    }
    let memory_max_bytes = fs::read_to_string(path.join("memory.max"))?
        .trim()
        .parse::<u64>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "memory limit is not hard"))?;
    let pids_max = fs::read_to_string(path.join("pids.max"))?
        .trim()
        .parse::<u64>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "process limit is not hard"))?;
    Limits {
        cpu_quota_us,
        cpu_period_us,
        memory_max_bytes,
        pids_max,
    }
    .validate()
}

fn parse_cgroup_populated(events: &str) -> io::Result<bool> {
    let mut populated = None;
    for line in events.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() == Some("populated") {
            if populated.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate populated cgroup event",
                ));
            }
            populated = match fields.next() {
                Some("0") if fields.next().is_none() => Some(false),
                Some("1") if fields.next().is_none() => Some(true),
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid populated cgroup event",
                    ))
                }
            };
        }
    }
    populated
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing populated cgroup event"))
}

#[cfg(not(test))]
fn ensure_cgroup2(root: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(root.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in cgroup path"))?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: path and stat point to valid NUL-terminated/input and writable storage.
    if unsafe { libc::statfs(path.as_ptr(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    const CGROUP2_SUPER_MAGIC: libc::c_long = 0x6367_7270;
    if stat.f_type as libc::c_long != CGROUP2_SUPER_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not mounted as cgroup v2",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    fn fake_tree() -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "ozma-cgroup-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        for (n, v) in [
            ("cgroup.controllers", "cpu memory pids"),
            ("cgroup.kill", ""),
            ("cgroup.procs", ""),
            ("cgroup.subtree_control", ""),
        ] {
            fs::write(p.join(n), v).unwrap();
        }
        p
    }
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);

    fn fake_workload(root: &Path, name: &str, populated: &str) {
        let path = root.join(name);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        for (file, value) in [
            ("cpu.max", "50000 100000"),
            ("memory.max", "1048576"),
            ("pids.max", "8"),
            ("cgroup.procs", "123\n"),
        ] {
            fs::write(path.join(file), value).unwrap();
        }
        fs::write(
            path.join("cgroup.events"),
            format!("populated {populated}\n"),
        )
        .unwrap();
    }

    #[test]
    fn inventory_reads_only_classified_direct_children_and_hard_limits() {
        let root = fake_tree();
        let uid = unsafe { libc::geteuid() };
        let manager = CgroupManager::open_delegated(&root, uid).unwrap();
        fake_workload(&root, "app-0123456789abcdef0123456789abcdef", "1");
        fake_workload(&root, "w-abcdef0123456789abcdef0123456789", "0");

        let inventory = manager.workload_inventory().unwrap();
        assert_eq!(inventory.len(), 2);
        assert_eq!(inventory[0].class, WorkloadCgroupClass::TrustedApp);
        assert!(inventory[0].populated);
        assert_eq!(inventory[0].processes, vec![123]);
        assert_eq!(inventory[0].limits.memory_max_bytes, 1 << 20);
        assert_eq!(inventory[1].class, WorkloadCgroupClass::NativeWorkload);
        assert!(!inventory[1].populated);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn inventory_fails_closed_on_unknown_or_unbounded_child() {
        let root = fake_tree();
        let uid = unsafe { libc::geteuid() };
        let manager = CgroupManager::open_delegated(&root, uid).unwrap();
        fake_workload(&root, "foreign-child", "0");
        assert!(manager.workload_inventory().is_err());
        fs::remove_dir_all(root.join("foreign-child")).unwrap();
        fake_workload(&root, "w-abcdef0123456789abcdef0123456789", "0");
        fs::write(
            root.join("w-abcdef0123456789abcdef0123456789/cpu.max"),
            "max 100000",
        )
        .unwrap();
        assert!(manager.workload_inventory().is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn inventory_fails_closed_on_nested_workload_cgroup() {
        let root = fake_tree();
        let uid = unsafe { libc::geteuid() };
        let manager = CgroupManager::open_delegated(&root, uid).unwrap();
        let leaf = root.join("w-abcdef0123456789abcdef0123456789");
        fs::create_dir(&leaf).unwrap();
        fs::create_dir(leaf.join("nested")).unwrap();
        assert!(manager.workload_inventory().is_err());
        let _ = fs::remove_dir_all(root);
    }
    #[test]
    fn opens_private_delegation_and_applies_limits() {
        let root = fake_tree();
        let uid = unsafe { libc::geteuid() };
        let mgr = CgroupManager::open_delegated(&root, uid).unwrap();
        let p = mgr
            .create(
                "job-1",
                Limits {
                    cpu_quota_us: 50000,
                    cpu_period_us: 100000,
                    memory_max_bytes: 1 << 20,
                    pids_max: 8,
                },
            )
            .unwrap();
        assert_eq!(
            fs::read_to_string(p.path().join("cpu.max")).unwrap(),
            "50000 100000"
        );
        assert_eq!(
            fs::read_to_string(p.path().join("memory.max")).unwrap(),
            "1048576"
        );
        assert_eq!(fs::read_to_string(p.path().join("pids.max")).unwrap(), "8");
        let _ = fs::remove_dir_all(root);
    }
    #[test]
    fn rejects_writable_root_and_invalid_id() {
        let root = fake_tree();
        let uid = unsafe { libc::geteuid() };
        fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(CgroupManager::open_delegated(&root, uid).is_err());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let mgr = CgroupManager::open_delegated(&root, uid).unwrap();
        assert!(mgr
            .create(
                "../escape",
                Limits {
                    cpu_quota_us: 1,
                    cpu_period_us: 1,
                    memory_max_bytes: 1,
                    pids_max: 1
                }
            )
            .is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn startup_recovery_removes_only_well_formed_stale_app_leaves() {
        let root = fake_tree();
        let uid = unsafe { libc::geteuid() };
        let manager = CgroupManager::open_delegated(&root, uid).unwrap();
        let stale = root.join("app-0123456789abcdef0123456789abcdef");
        fs::create_dir(&stale).unwrap();
        fs::set_permissions(&stale, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(stale.join("cgroup.kill"), "").unwrap();
        fs::write(stale.join("cgroup.events"), "populated 0\n").unwrap();
        fs::write(stale.join("cgroup.procs"), "123\n").unwrap();
        fs::write(stale.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
        let recovered = manager
            .cleanup_stale_app_workloads(std::time::Duration::from_millis(20))
            .unwrap();
        assert_eq!(
            recovered,
            [("app-0123456789abcdef0123456789abcdef".to_owned(), vec![123])]
        );
        assert!(!stale.exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn startup_recovery_fails_closed_on_malformed_app_name() {
        let root = fake_tree();
        let uid = unsafe { libc::geteuid() };
        let manager = CgroupManager::open_delegated(&root, uid).unwrap();
        fs::create_dir(root.join("app-not-a-launch-id")).unwrap();
        assert_eq!(
            manager
                .cleanup_stale_app_workloads(std::time::Duration::from_millis(20))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn startup_recovery_fails_closed_on_non_utf8_app_name() {
        use std::os::unix::ffi::OsStringExt;
        let root = fake_tree();
        let uid = unsafe { libc::geteuid() };
        let manager = CgroupManager::open_delegated(&root, uid).unwrap();
        fs::create_dir(root.join(std::ffi::OsString::from_vec(b"app-\xff".to_vec()))).unwrap();
        assert_eq!(
            manager.stale_app_workloads().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let _ = fs::remove_dir_all(root);
    }
}
