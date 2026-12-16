//! Development trusted launcher for locally allowlisted Linux applications.
//!
//! The launcher verifies a root-owned, non-writable executable by digest,
//! assigns a persistent unique workload UID/GID, places the child in a
//! private cgroup, and keeps it behind a pre-exec barrier until the
//! shared `SessionAuthority` has persisted its process lifetime and operation grant.
//! The allowlist and launch policy remain part of the trusted computing base;
//! this does not verify portable-app signatures, recover launcher state after
//! restart as a live session, or isolate filesystem/network access. Any future
//! runtime caller must use `new_recovered_with_session_authority`; the
//! unguarded constructors exist only for standalone development probes.

use crate::app_session::{AppSessionContext, SessionAuthority, SessionRegistry};
use crate::broker::{BrokerFault, Operation, PeerCredentials};
use crate::cgroup_v2::{
    CgroupManager, ChildStartBarrier, Limits, WorkloadCgroup, WorkloadUidAllocator,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

const MAX_ARGS: usize = 256;
const MAX_ARG_BYTES: usize = 4096;
const MAX_ENV_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone)]
pub struct TrustedAppSpec {
    app_id: String,
    executable: PathBuf,
    sha256: String,
    arguments: Vec<String>,
    environment: BTreeMap<String, String>,
    allowed_operations: BTreeSet<OperationKey>,
}

/// Stable representation used internally because broker operations do not
/// need to derive ordering just for launcher configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum OperationKey {
    Health,
    StatusRead,
    MappingBootstrap,
    WorkloadSubmit,
    WorkloadGet,
    WorkloadStop,
    MeshWorkloadSubmit,
    MeshWorkloadGet,
    MeshWorkloadStop,
    SettingsGet,
    SettingsPut,
    GenerationManagementReconcile,
    GenerationManagementInspect,
    GenerationManagementCancel,
    GenerationManagementRelease,
    OzmaFsGet,
    OzmaFsPut,
    OzmaFsOpen,
    OzmaFsRead,
    OzmaFsRenew,
    OzmaFsRelease,
    OzmaFsSnapshot,
    OzmaFsCommittedFeed,
    OzmaFsIndexQuery,
    OzmaFsObserve,
    OzmaFsWarm,
    OzmaFsResidencyRead,
    OzmaFsResidencyRelease,
    OzmaFsResidencyRenew,
    OzmaFsHttpOpen,
    OzmaFsHttpSearch,
    OzmaFsEntryLookup,
    OzmaFsEntryFeed,
    OzmaFsEntrySnapshot,
    OzmaFsEntryCreate,
    OzmaFsEntryMove,
    OzmaLogAppend,
    OzmaLogAppendSequenced,
    OzmaLogHead,
    OzmaLogTail,
    OzmaLogExport,
    OzmaFsSessionOpen,
    OzmaFsSessionJoin,
    OzmaFsSessionPropose,
    OzmaFsSessionObserve,
    OzmaFsSessionObservePayloads,
    OzmaFsSessionRevoke,
    OzmaFsSessionClose,
}

impl From<Operation> for OperationKey {
    fn from(value: Operation) -> Self {
        match value {
            Operation::Health => Self::Health,
            Operation::StatusRead => Self::StatusRead,
            Operation::MappingBootstrap => Self::MappingBootstrap,
            Operation::WorkloadSubmit => Self::WorkloadSubmit,
            Operation::WorkloadGet => Self::WorkloadGet,
            Operation::WorkloadStop => Self::WorkloadStop,
            Operation::MeshWorkloadSubmit => Self::MeshWorkloadSubmit,
            Operation::MeshWorkloadGet => Self::MeshWorkloadGet,
            Operation::MeshWorkloadStop => Self::MeshWorkloadStop,
            Operation::SettingsGet => Self::SettingsGet,
            Operation::SettingsPut => Self::SettingsPut,
            Operation::GenerationManagementReconcile => Self::GenerationManagementReconcile,
            Operation::GenerationManagementInspect => Self::GenerationManagementInspect,
            Operation::GenerationManagementCancel => Self::GenerationManagementCancel,
            Operation::GenerationManagementRelease => Self::GenerationManagementRelease,
            Operation::OzmaFsGet => Self::OzmaFsGet,
            Operation::OzmaFsPut => Self::OzmaFsPut,
            Operation::OzmaFsOpen => Self::OzmaFsOpen,
            Operation::OzmaFsRead => Self::OzmaFsRead,
            Operation::OzmaFsRenew => Self::OzmaFsRenew,
            Operation::OzmaFsRelease => Self::OzmaFsRelease,
            Operation::OzmaFsSnapshot => Self::OzmaFsSnapshot,
            Operation::OzmaFsCommittedFeed => Self::OzmaFsCommittedFeed,
            Operation::OzmaFsIndexQuery => Self::OzmaFsIndexQuery,
            Operation::OzmaFsObserve => Self::OzmaFsObserve,
            Operation::OzmaFsWarm => Self::OzmaFsWarm,
            Operation::OzmaFsResidencyRead => Self::OzmaFsResidencyRead,
            Operation::OzmaFsResidencyRelease => Self::OzmaFsResidencyRelease,
            Operation::OzmaFsResidencyRenew => Self::OzmaFsResidencyRenew,
            Operation::OzmaFsHttpOpen => Self::OzmaFsHttpOpen,
            Operation::OzmaFsHttpSearch => Self::OzmaFsHttpSearch,
            Operation::OzmaFsEntryLookup => Self::OzmaFsEntryLookup,
            Operation::OzmaFsEntryFeed => Self::OzmaFsEntryFeed,
            Operation::OzmaFsEntrySnapshot => Self::OzmaFsEntrySnapshot,
            Operation::OzmaFsEntryCreate => Self::OzmaFsEntryCreate,
            Operation::OzmaFsEntryMove => Self::OzmaFsEntryMove,
            Operation::OzmaLogAppend => Self::OzmaLogAppend,
            Operation::OzmaLogAppendSequenced => Self::OzmaLogAppendSequenced,
            Operation::OzmaLogHead => Self::OzmaLogHead,
            Operation::OzmaLogTail => Self::OzmaLogTail,
            Operation::OzmaLogExport => Self::OzmaLogExport,
            Operation::OzmaFsSessionOpen => Self::OzmaFsSessionOpen,
            Operation::OzmaFsSessionJoin => Self::OzmaFsSessionJoin,
            Operation::OzmaFsSessionPropose => Self::OzmaFsSessionPropose,
            Operation::OzmaFsSessionObserve => Self::OzmaFsSessionObserve,
            Operation::OzmaFsSessionObservePayloads => Self::OzmaFsSessionObservePayloads,
            Operation::OzmaFsSessionRevoke => Self::OzmaFsSessionRevoke,
            Operation::OzmaFsSessionClose => Self::OzmaFsSessionClose,
        }
    }
}

impl TrustedAppSpec {
    /// Create a local allowlist record. Only root-owned executables with no
    /// write bits are accepted at launch time; the digest is checked again at
    /// the effect boundary.
    pub fn new(
        app_id: impl Into<String>,
        executable: impl Into<PathBuf>,
        sha256: impl Into<String>,
        arguments: Vec<String>,
        environment: BTreeMap<String, String>,
        allowed_operations: Vec<Operation>,
    ) -> io::Result<Self> {
        let app_id = app_id.into();
        let sha256 = sha256.into().to_ascii_lowercase();
        if !valid_app_id(&app_id) || !valid_digest(&sha256) {
            return Err(invalid("invalid app ID or executable digest"));
        }
        if arguments.len() > MAX_ARGS
            || arguments
                .iter()
                .any(|value| value.len() > MAX_ARG_BYTES || value.contains('\0'))
            || arguments.iter().map(String::len).sum::<usize>() > 32 * 1024
        {
            return Err(invalid("invalid trusted app arguments"));
        }
        let mut env_size = 0usize;
        for (key, value) in &environment {
            if !valid_env_key(key)
                || key.starts_with("OZMA_")
                || key == "LD_PRELOAD"
                || key == "LD_LIBRARY_PATH"
                || value.contains('\0')
            {
                return Err(invalid("invalid trusted app environment"));
            }
            env_size = env_size
                .saturating_add(key.len())
                .saturating_add(value.len());
        }
        if env_size > MAX_ENV_BYTES {
            return Err(invalid("trusted app environment is too large"));
        }
        if allowed_operations.is_empty() {
            return Err(invalid("trusted app has no broker operation grants"));
        }
        let allowed_operations = allowed_operations
            .into_iter()
            .map(OperationKey::from)
            .collect::<BTreeSet<_>>();
        if allowed_operations.is_empty() {
            return Err(invalid("trusted app has no broker operation grants"));
        }
        let executable = executable.into();
        if !executable.is_absolute() {
            return Err(invalid("trusted app executable path must be absolute"));
        }
        Ok(Self {
            app_id,
            executable,
            sha256,
            arguments,
            environment,
            allowed_operations,
        })
    }
}

/// Policy result for one launch. The launcher does not trust request JSON to
/// construct this value; the caller must obtain it from local policy after
/// authenticating the user/session and deciding the owner scope.
#[derive(Debug, Clone)]
pub struct LaunchAuthorization {
    /// Must match the requested registered app ID.
    pub app_id: String,
    pub context: AppSessionContext,
    pub operations: Vec<Operation>,
}

pub trait AppLaunchPolicy {
    fn authorize_launch(&mut self, app_id: &str) -> Result<LaunchAuthorization, BrokerFault>;
}

struct ActiveApp {
    app_id: String,
    session: String,
    owner: String,
    child: Child,
    cgroup_name: String,
    cgroup: Option<WorkloadCgroup>,
}

/// Root-side launcher and session authorizer. Keep this object alive for the
/// lifetime of all launched apps and pass its shared authority to the broker.
/// A process receives no code execution opportunity until its
/// cgroup placement and peer/session binding are established.
pub struct TrustedAppLauncher {
    apps: BTreeMap<String, TrustedAppSpec>,
    cgroups: CgroupManager,
    uid_allocator: WorkloadUidAllocator,
    limits: Limits,
    sessions: SessionAuthority,
    active: BTreeMap<u32, ActiveApp>,
    _runtime_guard: Option<LauncherGuard>,
}

/// Trusted local adapter that requests stop for every workload owned by a
/// desktop session's policy-derived owner. Implementations must preserve the
/// admission rule that capacity remains reserved until an exact stopped
/// revision is observed.
pub trait DesktopSessionWorkloadStopper {
    fn stop_owned_workloads(&mut self, owner: &str, timeout: Duration) -> io::Result<()>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DesktopSessionLogoutPlan {
    owner: String,
    pids: Vec<u32>,
}

fn desktop_session_logout_plan(
    active: impl IntoIterator<Item = (u32, String, String)>,
    session: &str,
) -> io::Result<DesktopSessionLogoutPlan> {
    if session.is_empty() || session.len() > 128 || session.bytes().any(|b| b.is_ascii_control()) {
        return Err(invalid("invalid desktop session identifier"));
    }
    let mut owner: Option<String> = None;
    let mut pids = Vec::new();
    for (pid, app_session, app_owner) in active {
        if app_session != session {
            continue;
        }
        if owner
            .as_deref()
            .is_some_and(|existing| existing != app_owner)
        {
            return Err(invalid("desktop session is bound to multiple owners"));
        }
        owner = Some(app_owner);
        pids.push(pid);
    }
    let owner = owner.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "desktop session has no active apps",
        )
    })?;
    Ok(DesktopSessionLogoutPlan { owner, pids })
}

#[derive(Debug)]
struct LauncherGuard {
    _lock: File,
}

impl TrustedAppLauncher {
    /// Construct an isolated launcher for a standalone probe. Runtime callers
    /// must use `new_with_session_authority` and pass the same durable
    /// authority handle to the broker authorizer.
    pub fn new(
        cgroups: CgroupManager,
        uid_allocator: WorkloadUidAllocator,
        limits: Limits,
    ) -> io::Result<Self> {
        Self::new_with_session_authority(
            cgroups,
            uid_allocator,
            limits,
            SessionAuthority::new(SessionRegistry::default()),
        )
    }

    pub fn new_with_session_authority(
        cgroups: CgroupManager,
        uid_allocator: WorkloadUidAllocator,
        limits: Limits,
        sessions: SessionAuthority,
    ) -> io::Result<Self> {
        require_launch_privileges()?;
        limits.validate()?;
        Ok(Self {
            apps: BTreeMap::new(),
            cgroups,
            uid_allocator,
            limits,
            sessions,
            active: BTreeMap::new(),
            _runtime_guard: None,
        })
    }

    /// Construct a single runtime launcher only after acquiring its private
    /// singleton lock and cleaning every stale `app-<launch-id>` cgroup.
    /// Failure disables all clones of the supplied app authority before
    /// returning, so callers cannot continue serving app requests after
    /// uncertain recovery.
    pub fn new_recovered_with_session_authority(
        cgroups: CgroupManager,
        uid_allocator: WorkloadUidAllocator,
        limits: Limits,
        sessions: SessionAuthority,
        lock_path: impl Into<PathBuf>,
    ) -> io::Result<Self> {
        if let Err(error) = require_launch_privileges().and_then(|()| limits.validate().map(|_| ()))
        {
            sessions.disable();
            return Err(error);
        }
        let guard = match acquire_launcher_guard(&lock_path.into(), unsafe { libc::geteuid() }) {
            Ok(guard) => guard,
            Err(error) => {
                sessions.disable();
                return Err(error);
            }
        };
        let stale = match cgroups.stale_app_workloads() {
            Ok(recovered) => recovered,
            Err(error) => {
                sessions.disable();
                return Err(error);
            }
        };
        for (_, pids) in &stale {
            for pid in pids {
                if let Err(error) = sessions.revoke_pid(*pid) {
                    sessions.disable();
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("cannot revoke recovered app process binding: {error:?}"),
                    ));
                }
            }
        }
        if let Err(error) = cgroups.cleanup_stale_app_workloads(Duration::from_secs(2)) {
            sessions.disable();
            return Err(error);
        }
        Ok(Self {
            apps: BTreeMap::new(),
            cgroups,
            uid_allocator,
            limits,
            sessions,
            active: BTreeMap::new(),
            _runtime_guard: Some(guard),
        })
    }

    pub fn register(&mut self, spec: TrustedAppSpec) -> io::Result<()> {
        if self.apps.contains_key(&spec.app_id) {
            return Err(invalid("duplicate trusted app ID"));
        }
        self.apps.insert(spec.app_id.clone(), spec);
        Ok(())
    }

    pub fn session_authority(&self) -> SessionAuthority {
        self.sessions.clone()
    }

    /// Mutable access for the standalone guest probe. Runtime composition
    /// should pass `session_authority()` to the broker rather than borrow the
    /// launcher's internal field.
    pub fn sessions_mut(&mut self) -> &mut SessionAuthority {
        &mut self.sessions
    }

    pub fn active_pids(&self) -> impl Iterator<Item = u32> + '_ {
        self.active.keys().copied()
    }

    pub fn active_app_ids(&self) -> impl Iterator<Item = &str> + '_ {
        self.active.values().map(|active| active.app_id.as_str())
    }

    pub fn active_workload_cgroups(&self) -> impl Iterator<Item = (&str, &str)> + '_ {
        self.active
            .values()
            .map(|active| (active.app_id.as_str(), active.cgroup_name.as_str()))
    }

    pub fn workload_inventory(&self) -> io::Result<Vec<crate::cgroup_v2::WorkloadCgroupInventory>> {
        self.cgroups.workload_inventory()
    }

    /// Launch a pre-registered app under a policy-issued identity and
    /// operation grant. UID/GID allocation is monotonic and persistent.
    pub fn launch<P: AppLaunchPolicy>(&mut self, app_id: &str, policy: &mut P) -> io::Result<u32> {
        let spec = self
            .apps
            .get(app_id)
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "app is not allowlisted"))?;
        let authorization = policy
            .authorize_launch(app_id)
            .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "app launch denied"))?;
        validate_authorization(app_id, &spec, &authorization)?;
        let executable = open_verified_executable(&spec)
            .map_err(|error| launch_stage_error("verify executable", error))?;
        let launch_id =
            random_launch_id().map_err(|error| launch_stage_error("create launch ID", error))?;
        let identity = self
            .uid_allocator
            .allocate(&launch_id)
            .map_err(|error| launch_stage_error("allocate app identity", error))?;
        let cgroup_name = format!("app-{}", &launch_id[..32]);
        let cgroup = self
            .cgroups
            .create(&cgroup_name, self.limits)
            .map_err(|error| launch_stage_error("create app cgroup", error))?;
        let executable_fd = executable.as_raw_fd();
        let executable_path = format!("/proc/self/fd/{executable_fd}");

        let barrier = match ChildStartBarrier::new() {
            Ok(barrier) => barrier,
            Err(error) => {
                let _ = cgroup.remove_if_empty();
                return Err(error);
            }
        };
        let mut pid_pipe = [-1; 2];
        if unsafe { libc::pipe2(pid_pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            let error = io::Error::last_os_error();
            let _ = cgroup.remove_if_empty();
            return Err(error);
        }
        let (pid_read_fd, pid_write_fd) = (pid_pipe[0], pid_pipe[1]);
        // SAFETY: ownership of the read descriptor transfers to this File.
        let mut pid_reader = unsafe { File::from_raw_fd(pid_read_fd) };
        let cap_last = match fs::read_to_string("/proc/sys/kernel/cap_last_cap").and_then(|value| {
            value
                .trim()
                .parse::<u32>()
                .map_err(|_| invalid("invalid cap_last_cap"))
        }) {
            Ok(value) => value,
            Err(error) => {
                unsafe { libc::close(pid_write_fd) };
                let _ = cgroup.remove_if_empty();
                return Err(error);
            }
        };

        let argv = std::iter::once(spec.executable.as_os_str().to_string_lossy().into_owned())
            .chain(spec.arguments.iter().cloned())
            .map(|value| CString::new(value).map_err(|_| invalid("NUL in app argument")))
            .collect::<io::Result<Vec<_>>>()?;
        let env = spec
            .environment
            .iter()
            .map(|(key, value)| CString::new(format!("{key}={value}")))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| invalid("NUL in app environment"))?;
        // Precompute pointer tables before fork: pre_exec hooks run in a
        // multithreaded process and must not allocate after fork.
        let mut argv_ptrs = argv
            .iter()
            .map(|value| value.as_ptr() as usize)
            .collect::<Vec<_>>();
        argv_ptrs.push(0);
        let mut env_ptrs = env
            .iter()
            .map(|value| value.as_ptr() as usize)
            .collect::<Vec<_>>();
        env_ptrs.push(0);
        // The command path is only a fallback for std's spawn machinery. The
        // final pre-exec hook below uses execveat on the already verified fd,
        // avoiding a second permission check through /proc/self/fd after the
        // child changes credentials.
        let mut command = Command::new(&executable_path);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // Hooks are registered in execution order: create a dedicated process
        // group, report PID, block, then drop privileges and preserve the
        // already-verified executable FD for exec.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
            command.pre_exec(move || report_child_pid(pid_read_fd, pid_write_fd));
        }
        barrier.install(&mut command);
        unsafe {
            command.pre_exec(move || {
                drop_privileges(identity.uid, identity.gid, cap_last)
                    .map_err(|error| launch_stage_error("drop app privileges", error))?;
                let flags = libc::fcntl(executable_fd, libc::F_GETFD);
                if flags < 0
                    || libc::fcntl(executable_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                let empty_path = b"\0";
                // SAFETY: all strings and pointer arrays remain alive through
                // the syscall; AT_EMPTY_PATH executes the pinned open fd.
                let result = libc::syscall(
                    libc::SYS_execveat,
                    executable_fd,
                    empty_path.as_ptr(),
                    argv_ptrs.as_ptr().cast::<*const libc::c_char>(),
                    env_ptrs.as_ptr().cast::<*const libc::c_char>(),
                    libc::AT_EMPTY_PATH,
                );
                if result < 0 {
                    return Err(launch_stage_error(
                        "execveat verified app fd",
                        io::Error::last_os_error(),
                    ));
                }
                unreachable!("execveat only returns on failure")
            });
        }

        let spawn = thread::spawn(move || {
            let result = command.spawn();
            if result.is_err() {
                unsafe { libc::close(pid_write_fd) };
            }
            result
        });
        let mut pid_bytes = [0; 4];
        if let Err(error) = pid_reader.read_exact(&mut pid_bytes) {
            drop(barrier);
            let spawn_result = spawn
                .join()
                .map_err(|_| io::Error::other("app spawn thread panicked"))?;
            if let Ok(mut child) = spawn_result {
                let _ = child.kill();
                let _ = child.wait();
            }
            let _ = cgroup.kill_members_and_wait(Duration::from_secs(2));
            let _ = cgroup.remove_if_empty();
            return Err(error);
        }
        unsafe { libc::close(pid_write_fd) };
        let pid = u32::from_ne_bytes(pid_bytes);
        if pid == 0 {
            drop(barrier);
            let _ = spawn.join();
            let _ = cgroup.kill_members_and_wait(Duration::from_secs(2));
            let _ = cgroup.remove_if_empty();
            return Err(invalid("launcher received zero child PID"));
        }

        if let Err(error) = write_pid_to_cgroup(&cgroup, pid) {
            drop(barrier);
            let spawn_result = spawn
                .join()
                .map_err(|_| io::Error::other("app spawn thread panicked"))?;
            if let Ok(mut child) = spawn_result {
                let _ = cgroup.kill_and_reap_timeout(&mut child, Duration::from_secs(2));
            } else {
                let _ = cgroup.kill_members_and_wait(Duration::from_secs(2));
            }
            let _ = cgroup.remove_if_empty();
            return Err(error);
        }
        let peer = PeerCredentials {
            pid,
            uid: identity.uid,
            gid: identity.gid,
        };
        let desktop_session = authorization.context.session.clone();
        let desktop_owner = authorization.context.owner.clone();
        if let Err(error) =
            self.sessions
                .bind_verified(peer, authorization.context, authorization.operations)
        {
            drop(barrier);
            let spawn_result = spawn
                .join()
                .map_err(|_| io::Error::other("app spawn thread panicked"))?;
            if let Ok(mut child) = spawn_result {
                let _ = cgroup.kill_and_reap_timeout(&mut child, Duration::from_secs(2));
            } else {
                let _ = cgroup.kill_members_and_wait(Duration::from_secs(2));
            }
            let _ = cgroup.remove_if_empty();
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("cannot bind launched app session: {error:?}"),
            ));
        }

        if let Err(error) = barrier.release() {
            let _ = self.sessions.revoke_pid(pid);
            let spawn_result = spawn
                .join()
                .map_err(|_| io::Error::other("app spawn thread panicked"))?;
            if let Ok(mut child) = spawn_result {
                let _ = cgroup.kill_and_reap_timeout(&mut child, Duration::from_secs(2));
            } else {
                let _ = cgroup.kill_members_and_wait(Duration::from_secs(2));
            }
            let _ = cgroup.remove_if_empty();
            return Err(error);
        }
        let spawn_result = match spawn.join() {
            Ok(result) => result,
            Err(_) => {
                let _ = self.sessions.revoke_pid(pid);
                let _ = self
                    .cgroups
                    .cleanup_stale(&cgroup_name, Duration::from_secs(2));
                return Err(io::Error::other("app spawn thread panicked"));
            }
        };
        let mut child = match spawn_result {
            Ok(child) if child.id() == pid => child,
            Ok(mut child) => {
                let _ = self.sessions.revoke_pid(pid);
                let _ = cgroup.kill_and_reap_timeout(&mut child, Duration::from_secs(2));
                let _ = cgroup.remove_if_empty();
                return Err(invalid("pre-exec PID handoff mismatch"));
            }
            Err(error) => {
                let _ = self.sessions.revoke_pid(pid);
                let _ = cgroup.kill_members_and_wait(Duration::from_secs(2));
                let _ = cgroup.remove_if_empty();
                return Err(launch_stage_error("spawn app", error));
            }
        };
        // A child that exits during launch is not left with a live broker
        // binding. The cgroup is cleaned before returning an error.
        match child.try_wait() {
            Ok(Some(_)) => {
                let _ = self.sessions.revoke_pid(pid);
                self.cgroups
                    .cleanup_stale(&cgroup_name, Duration::from_secs(2))?;
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "trusted app exited during launch",
                ));
            }
            Ok(None) => {}
            Err(error) => {
                let _ = self.sessions.revoke_pid(pid);
                let _ = cgroup.kill_and_reap_timeout(&mut child, Duration::from_secs(2));
                let _ = self
                    .cgroups
                    .cleanup_stale(&cgroup_name, Duration::from_secs(2));
                return Err(error);
            }
        }
        self.active.insert(
            pid,
            ActiveApp {
                app_id: spec.app_id,
                session: desktop_session,
                owner: desktop_owner,
                child,
                cgroup_name,
                cgroup: Some(cgroup),
            },
        );
        Ok(pid)
    }

    /// Stop one launched app. Revocation occurs before process cleanup.
    pub fn stop(&mut self, pid: u32, timeout: Duration) -> io::Result<()> {
        let revoke_result = self.sessions.revoke_pid(pid);
        let mut active = self
            .active
            .remove(&pid)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "app process not active"))?;
        if let Some(cgroup) = active.cgroup.take() {
            if let Err(error) = cgroup.kill_and_reap_timeout(&mut active.child, timeout) {
                active.cgroup = Some(cgroup);
                self.active.insert(pid, active);
                return Err(error);
            }
        }
        if let Err(error) = self.cgroups.cleanup_stale(&active.cgroup_name, timeout) {
            self.active.insert(pid, active);
            return Err(error);
        }
        revoke_result.map_err(|error| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("app session authority unavailable after stop: {error:?}"),
            )
        })
    }

    /// Reap naturally exited direct children, kill any surviving cgroup
    /// descendants, remove empty leaves, and revoke their broker bindings.
    pub fn reap_exited(&mut self, timeout: Duration) -> io::Result<Vec<(u32, String)>> {
        let pids: Vec<u32> = self.active.keys().copied().collect();
        let mut reaped = Vec::new();
        for pid in pids {
            let exited = self
                .active
                .get_mut(&pid)
                .ok_or_else(|| io::Error::other("active app disappeared"))?
                .child
                .try_wait()?
                .is_some();
            if !exited {
                continue;
            }
            let revoke_result = self.sessions.revoke_pid(pid);
            let mut active = self
                .active
                .remove(&pid)
                .ok_or_else(|| io::Error::other("active app disappeared"))?;
            if let Some(cgroup) = active.cgroup.take() {
                if let Err(error) = cgroup.kill_members_and_wait(timeout) {
                    active.cgroup = Some(cgroup);
                    self.active.insert(pid, active);
                    return Err(error);
                }
            }
            if let Err(error) = self.cgroups.cleanup_stale(&active.cgroup_name, timeout) {
                self.active.insert(pid, active);
                return Err(error);
            }
            revoke_result.map_err(|error| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("app session authority unavailable after exit: {error:?}"),
                )
            })?;
            reaped.push((pid, active.app_id));
        }
        Ok(reaped)
    }

    pub fn shutdown(&mut self, timeout: Duration) -> io::Result<()> {
        let pids: Vec<u32> = self.active.keys().copied().collect();
        attempt_all_stops(pids, |pid| self.stop(pid, timeout))
    }

    /// Log out one host-authenticated desktop session. The shared broker
    /// bindings are durably revoked first, then all session apps are stopped,
    /// and finally the supplied admission-aware adapter stops session-owned
    /// workloads. This method consumes only host-issued session context; it is
    /// deliberately not exposed as a portable-app operation.
    pub fn logout_desktop_session<W: DesktopSessionWorkloadStopper>(
        &mut self,
        session: &str,
        workloads: &mut W,
        timeout: Duration,
    ) -> io::Result<()> {
        let plan = desktop_session_logout_plan(
            self.active
                .iter()
                .map(|(pid, app)| (*pid, app.session.clone(), app.owner.clone())),
            session,
        )?;
        let revoked = self.sessions.revoke_session(session).map_err(|error| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("cannot durably revoke desktop session: {error:?}"),
            )
        })?;
        if revoked.iter().any(|pid| !plan.pids.contains(pid)) {
            self.sessions.disable();
            return Err(invalid(
                "desktop session has a process outside the active launcher set",
            ));
        }

        let mut first_error = None;
        for pid in &plan.pids {
            if let Err(error) = self.stop(*pid, timeout) {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
        if let Err(error) = workloads.stop_owned_workloads(&plan.owner, timeout) {
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

fn attempt_all_stops(
    pids: impl IntoIterator<Item = u32>,
    mut stop: impl FnMut(u32) -> io::Result<()>,
) -> io::Result<()> {
    let mut first_error = None;
    for pid in pids {
        if let Err(error) = stop(pid) {
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn validate_authorization(
    requested_app_id: &str,
    spec: &TrustedAppSpec,
    authorization: &LaunchAuthorization,
) -> io::Result<()> {
    if authorization.app_id != requested_app_id || spec.app_id != requested_app_id {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "launch policy app identity does not match registered app",
        ));
    }
    for value in [
        &authorization.context.app_instance,
        &authorization.context.session,
        &authorization.context.owner,
    ] {
        if value.is_empty()
            || value.len() > 128
            || value.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(invalid("invalid policy-issued app/session context"));
        }
    }
    if authorization.operations.is_empty()
        || authorization.operations.iter().any(|operation| {
            !spec
                .allowed_operations
                .contains(&OperationKey::from(*operation))
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "launch policy requested an operation outside the app allowlist",
        ));
    }
    Ok(())
}

fn open_verified_executable(spec: &TrustedAppSpec) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    let mut file = options.open(&spec.executable)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o111 == 0
        || metadata.mode() & 0o222 != 0
        || metadata.nlink() != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "app executable must be a root-owned, non-writable single-link regular file (regular={}, uid={}, mode={:o}, links={})",
                metadata.is_file(),
                metadata.uid(),
                metadata.mode() & 0o7777,
                metadata.nlink()
            ),
        ));
    }
    let mut digest = Sha256::new();
    let mut buffer = [0; 32 * 1024];
    loop {
        let bytes = file.read(&mut buffer)?;
        if bytes == 0 {
            break;
        }
        digest.update(&buffer[..bytes]);
    }
    if format!("{:x}", digest.finalize()) != spec.sha256 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "app executable digest mismatch",
        ));
    }
    file.rewind()?;
    Ok(file)
}

fn write_pid_to_cgroup(cgroup: &WorkloadCgroup, pid: u32) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(cgroup.path().join("cgroup.procs"))?;
    file.write_all(pid.to_string().as_bytes())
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

fn require_launch_privileges() -> io::Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "trusted app launch requires root",
        ));
    }
    let status = fs::read_to_string("/proc/self/status")?;
    let effective = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:\t"))
        .and_then(|value| u64::from_str_radix(value.trim(), 16).ok())
        .ok_or_else(|| invalid("cannot read effective capabilities"))?;
    let required = (1u64 << 6) | (1u64 << 7) | (1u64 << 8);
    if effective & required != required {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "trusted app launch requires CAP_SETGID, CAP_SETUID, CAP_SETPCAP",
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
    let mut header = CapHeader {
        version: 0x2008_0522,
        pid: 0,
    };
    let mut data = [
        CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
        CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
    ];
    // SAFETY: arguments match Linux capset's versioned header and data ABI.
    if unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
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

fn random_launch_id() -> io::Result<String> {
    let mut bytes = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|value| format!("{value:02x}")).collect())
}

fn valid_app_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_env_key(value: &str) -> bool {
    let mut bytes = value.bytes();
    matches!(bytes.next(), Some(b'A'..=b'Z' | b'a'..=b'z' | b'_'))
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn launch_stage_error(stage: &str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{stage}: {error}"))
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn acquire_launcher_guard(path: &std::path::Path, owner_uid: u32) -> io::Result<LauncherGuard> {
    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    if !parent.is_absolute() || fs::canonicalize(parent)? != parent {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "launcher lock parent must be an absolute path without symlink components",
        ));
    }
    let parent_metadata = fs::symlink_metadata(parent)?;
    if !parent_metadata.is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.uid() != owner_uid
        || parent_metadata.mode() & 0o077 != 0
        || parent_metadata.mode() & 0o700 != 0o700
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "launcher lock parent must be an owned private directory",
        ));
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let lock = options.open(path)?;
    let metadata = lock.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
        || metadata.mode() & 0o600 != 0o600
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "launcher lock must be an owned private regular file",
        ));
    }
    // SAFETY: `lock` owns a valid descriptor for the duration of this call.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "another trusted app launcher is active",
            ));
        }
        return Err(error);
    }
    Ok(LauncherGuard { _lock: lock })
}

/// Clean an unconfigured app cgroup root only while holding the same
/// single-writer fence used by a configured launcher. Without that fence, a
/// concurrent live app host may still own populated cgroups and broker
/// sessions; callers must treat lock failure as incomplete recovery.
pub(crate) fn cleanup_unconfigured_app_workloads(
    cgroup_root: &Path,
    lock_path: &Path,
    owner_uid: u32,
    timeout: Duration,
) -> io::Result<()> {
    let _guard = acquire_launcher_guard(lock_path, owner_uid)?;
    match fs::symlink_metadata(cgroup_root) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
        Ok(_) => {}
    }
    let manager = CgroupManager::open_delegated(cgroup_root, owner_uid)?;
    manager.cleanup_stale_app_workloads(timeout).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_session_logout_plan_scopes_apps_and_owner() {
        let plan = desktop_session_logout_plan(
            [
                (11, "user-session-a".into(), "user-a-session-a".into()),
                (12, "user-session-b".into(), "user-b-session-b".into()),
                (13, "user-session-a".into(), "user-a-session-a".into()),
            ],
            "user-session-a",
        )
        .unwrap();
        assert_eq!(plan.pids, [11, 13]);
        assert_eq!(plan.owner, "user-a-session-a");
    }

    #[test]
    fn desktop_session_logout_plan_rejects_ambiguous_or_missing_ownership() {
        assert_eq!(
            desktop_session_logout_plan(
                [
                    (11, "session-a".into(), "owner-a".into()),
                    (12, "session-a".into(), "owner-b".into()),
                ],
                "session-a",
            )
            .unwrap_err()
            .to_string(),
            "desktop session is bound to multiple owners"
        );
        assert_eq!(
            desktop_session_logout_plan([(11, "session-a".into(), "owner-a".into())], "session-b",)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn shutdown_attempts_every_child_after_a_stop_failure() {
        let mut attempted = Vec::new();
        let result = attempt_all_stops([11, 12, 13], |pid| {
            attempted.push(pid);
            if pid == 11 {
                Err(io::Error::other("first child could not be stopped"))
            } else {
                Ok(())
            }
        });
        assert_eq!(attempted, [11, 12, 13]);
        assert_eq!(
            result.unwrap_err().to_string(),
            "first child could not be stopped"
        );
    }
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    #[test]
    fn spec_rejects_user_writable_or_invalid_records() {
        let path = Path::new("/bin/sh");
        let mut environment = BTreeMap::new();
        environment.insert("LD_PRELOAD".into(), "evil.so".into());
        assert!(TrustedAppSpec::new(
            "app.test",
            path,
            "0".repeat(64),
            vec![],
            environment,
            vec![Operation::SettingsGet],
        )
        .is_err());
        assert!(TrustedAppSpec::new(
            "../app",
            path,
            "0".repeat(64),
            vec![],
            BTreeMap::new(),
            vec![Operation::SettingsGet],
        )
        .is_err());
        assert!(TrustedAppSpec::new(
            "app.test",
            "relative/path",
            "0".repeat(64),
            vec![],
            BTreeMap::new(),
            vec![Operation::SettingsGet],
        )
        .is_err());
    }

    #[test]
    fn policy_cannot_expand_manifest_operation_allowlist() {
        let spec = TrustedAppSpec {
            app_id: "app.test".into(),
            executable: PathBuf::from("/bin/sh"),
            sha256: "0".repeat(64),
            arguments: Vec::new(),
            environment: BTreeMap::new(),
            allowed_operations: BTreeSet::from([OperationKey::SettingsGet]),
        };
        let authorization = LaunchAuthorization {
            app_id: "app.test".into(),
            context: AppSessionContext {
                app_instance: "app.test@1".into(),
                session: "session.1".into(),
                owner: "owner.1".into(),
                artifact_sha256: None,
                session_log_limits: None,
                settings: None,
            },
            operations: vec![Operation::SettingsGet, Operation::SettingsPut],
        };
        assert!(validate_authorization("app.test", &spec, &authorization).is_err());
        let mut mismatched = authorization;
        mismatched.app_id = "app.other".into();
        assert!(validate_authorization("app.test", &spec, &mismatched).is_err());
    }

    #[test]
    fn executable_open_rejects_writable_files_even_with_matching_digest() {
        let dir = std::env::temp_dir().join(format!(
            "ozma-launcher-writable-{}-{}",
            unsafe { libc::geteuid() },
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("app");
        fs::write(&path, b"not an executable").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        let spec = TrustedAppSpec {
            app_id: "app.test".into(),
            executable: path,
            sha256: "0".repeat(64),
            arguments: Vec::new(),
            environment: BTreeMap::new(),
            allowed_operations: BTreeSet::from([OperationKey::SettingsGet]),
        };
        assert_eq!(
            open_verified_executable(&spec).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn launcher_guard_is_single_writer_and_requires_private_parent() {
        let dir = std::env::temp_dir().join(format!(
            "ozma-launcher-lock-{}-{}",
            unsafe { libc::geteuid() },
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("launcher.lock");
        let owner = unsafe { libc::geteuid() };
        let first = acquire_launcher_guard(&path, owner).unwrap();
        assert_eq!(
            acquire_launcher_guard(&path, owner).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        drop(first);
        let second = acquire_launcher_guard(&path, owner).unwrap();
        drop(second);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o770)).unwrap();
        assert_eq!(
            acquire_launcher_guard(&path, owner).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unconfigured_cleanup_requires_the_launcher_single_writer_fence() {
        let dir = std::env::temp_dir().join(format!(
            "ozma-app-cleanup-fence-{}-{}",
            unsafe { libc::geteuid() },
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let lock_path = dir.join("launcher.lock");
        let cgroup_root = dir.join("missing-workloads");
        let owner = unsafe { libc::geteuid() };
        let guard = acquire_launcher_guard(&lock_path, owner).unwrap();
        assert_eq!(
            cleanup_unconfigured_app_workloads(
                &cgroup_root,
                &lock_path,
                owner,
                Duration::from_millis(10),
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::AddrInUse
        );
        drop(guard);
        cleanup_unconfigured_app_workloads(
            &cgroup_root,
            &lock_path,
            owner,
            Duration::from_millis(10),
        )
        .unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}
