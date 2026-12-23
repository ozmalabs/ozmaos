pub use ozmad::{
    admission, boot_integrity, broker, broker_health, broker_listener, enrollment, generation,
    generation_trust_policy, native_process, seed, update_transaction, workload,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::ffi::CString;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

// Synthetic security and storage models are compiled only into the test
// harness; production runtime paths do not instantiate these fakes.
#[cfg(test)]
#[path = "model/ab_update_model.rs"]
mod ab_update_model;
#[cfg(test)]
#[path = "model/exclusive_volume_model.rs"]
mod exclusive_volume_model;
#[cfg(feature = "qemu-smoke")]
#[path = "qemu_update_transaction.rs"]
mod qemu_update_transaction;
#[cfg(test)]
#[path = "model/status_wire_model.rs"]
mod status_wire_model;
#[cfg(test)]
#[path = "model/transition_model.rs"]
mod transition_model;
#[cfg(test)]
#[path = "model/trial_rollback_model.rs"]
mod trial_rollback_model;
#[cfg(test)]
mod unlock_model;

use enrollment::{
    BeginEnrollment, EnrollmentIdentity, EnrollmentState, NodeId, PublicKeyFingerprint,
};

const SUPERVISOR_RESTART_LIMIT: u32 = 5;
const BASE_BACKOFF_MS: u64 = 250;

static SERVICE_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn stop_service(_: libc::c_int) {
    SERVICE_STOP.store(true, std::sync::atomic::Ordering::Relaxed);
}

fn appimage_service(args: &[std::ffi::OsString]) -> io::Result<i32> {
    use std::os::unix::process::CommandExt;
    use std::sync::atomic::Ordering;
    let [script, catalog, kernel, busybox, delegation] = args else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected CATALOG_SCRIPT CATALOG KERNEL BUSYBOX CGROUP_ROOT",
        ));
    };
    let mut root = delegation.clone();
    if delegation == "auto" {
        let membership = std::fs::read_to_string("/proc/self/cgroup")?;
        let relative = membership
            .trim()
            .strip_prefix("0::/")
            .ok_or_else(|| io::Error::other("expected cgroup v2"))?;
        let path = Path::new("/sys/fs/cgroup").join(relative).canonicalize()?;
        if !path.starts_with("/sys/fs/cgroup")
            || path.extension() != Some(std::ffi::OsStr::new("service"))
            || std::fs::read_to_string(path.join("cgroup.procs"))?.trim()
                != std::process::id().to_string()
        {
            return Err(io::Error::other(
                "expected dedicated delegated user service",
            ));
        }
        let launcher = path.join("launcher");
        std::fs::create_dir_all(&launcher)?;
        std::fs::write(launcher.join("cgroup.procs"), "0")?;
        std::fs::write(path.join("cgroup.subtree_control"), "+cpu +memory +pids")?;
        root = path.into_os_string();
    }
    unsafe {
        libc::signal(
            libc::SIGTERM,
            stop_service as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            stop_service as *const () as libc::sighandler_t,
        );
    }
    let parent = std::process::id();
    let mut command = std::process::Command::new("/usr/bin/python3");
    command
        .arg(script)
        .arg(catalog)
        .arg("serve")
        .args([kernel, busybox, &root]);
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != parent as i32 {
                return Err(io::Error::from_raw_os_error(libc::EINTR));
            }
            Ok(())
        });
    }
    for attempt in 0..=3 {
        if SERVICE_STOP.load(Ordering::Relaxed) {
            return Ok(0);
        }
        let mut worker = command.spawn()?;
        let status = loop {
            if let Some(status) = worker.try_wait()? {
                break status;
            }
            if SERVICE_STOP.load(Ordering::Relaxed) {
                unsafe {
                    libc::kill(worker.id() as i32, libc::SIGTERM);
                }
                return Ok(worker.wait()?.code().unwrap_or(1));
            }
            thread::sleep(Duration::from_millis(100));
        };
        if status.success() || attempt == 3 {
            return Ok(status.code().unwrap_or(1));
        }
        eprintln!("ozmad: catalog worker exited {status}; retrying");
        thread::sleep(Duration::from_secs(1 << attempt));
    }
    unreachable!()
}

fn main() {
    // Explicit development mode only. Never run a user-supplied launcher as init or root.
    if env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--appimage-service")) {
        if unsafe {
            libc::getpid() == 1 || libc::geteuid() == 0 || libc::getuid() != libc::geteuid()
        } {
            eprintln!("AppImage service requires an unprivileged user");
            std::process::exit(2);
        }
        let args: Vec<_> = env::args_os().skip(2).collect();
        std::process::exit(appimage_service(&args).unwrap_or_else(|error| {
            eprintln!("cannot start AppImage service: {error}");
            1
        }));
    }
    if unsafe { libc::getpid() } == 1 && env::var_os("OZMA_TEST_WRAPPER").is_none() {
        if env::var_os("OZMA_SKIP_MOUNTS").is_none() {
            if let Err(error) = mount_early_filesystems() {
                eprintln!("ozmad-init: early setup failed: {error}");
                poweroff_recovery();
            }
            if let Err(error) = ensure_cgroup_root() {
                // cgroup v2 is a workload capability, not a prerequisite for
                // PID1, diagnostics, or recovery startup. Backends requiring
                // cgroup enforcement must fail closed when it is unavailable.
                eprintln!("ozmad-init: cgroup workload capability unavailable: {error}");
            } else {
                match ozmad::cgroup_v2::bootstrap_pid1(
                    "/sys/fs/cgroup",
                    "ozma-system",
                    "ozma-workloads",
                ) {
                    Ok(workloads_root) => eprintln!(
                        "ozmad-init: cgroup v2 workload hierarchy prepared at {}",
                        workloads_root.display()
                    ),
                    Err(error) => {
                        eprintln!("ozmad-init: cgroup workload capability unavailable: {error}")
                    }
                }
            }
        }
        pid1_init_loop();
    } else {
        supervisor();
    }
}

fn pid1_init_loop() -> ! {
    let _ = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
    let child = unsafe { libc::fork() };
    if child < 0 {
        eprintln!(
            "ozmad-init: initial fork failed: {}",
            io::Error::last_os_error()
        );
        poweroff_recovery();
    }
    if child == 0 {
        #[cfg(feature = "qemu-smoke")]
        unsafe {
            libc::setenv(c"OZMA_QEMU_SMOKE_EXIT_ONCE".as_ptr(), c"1".as_ptr(), 1)
        };
        unsafe { libc::setenv(c"OZMA_SUPERVISOR_CHILD".as_ptr(), c"1".as_ptr(), 1) };
        if unsafe { libc::setsid() } < 0 {
            eprintln!("ozmad: setsid failed: {}", io::Error::last_os_error());
            unsafe { libc::_exit(111) }
        }
        supervisor();
    }
    monitor_supervisor(child)
}

fn supervisor() {
    let pid = unsafe { libc::getpid() };
    let role = if pid == 1 {
        "pid1-init"
    } else if env::var_os("OZMA_SUPERVISOR_CHILD").is_some() {
        "forked-child"
    } else {
        "standalone"
    };
    println!("ozmad: supervisor role={role} pid={}", unsafe {
        libc::getpid()
    });
    if pid == 1 {
        pid1_init_loop();
    }
    if let Err(error) = run_supervisor() {
        eprintln!("ozmad: supervisor failed: {error}");
        std::process::exit(1);
    }
}

fn monitor_supervisor(mut child: libc::pid_t) -> ! {
    let mut consecutive_failures = 0;
    loop {
        match wait_for_child(child) {
            Ok(status) if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 => {
                consecutive_failures = 0;
                eprintln!("ozmad-init: supervisor exited cleanly; restarting after reconcile");
            }
            Ok(_) => {
                consecutive_failures += 1;
                eprintln!("ozmad-init: supervisor child exited; failure {consecutive_failures}");
            }
            Err(error) => {
                eprintln!("ozmad-init: waitpid failed: {error}");
                consecutive_failures += 1;
            }
        }
        reap_orphans();
        if consecutive_failures >= SUPERVISOR_RESTART_LIMIT {
            eprintln!("ozmad-init: restart limit reached; requesting recovery reboot");
            poweroff_recovery();
        }
        thread::sleep(restart_backoff(consecutive_failures));
        match spawn_supervisor_child() {
            Ok(pid) => child = pid,
            Err(error) => {
                consecutive_failures += 1;
                eprintln!("ozmad-init: fork failed: {error}");
                if consecutive_failures >= SUPERVISOR_RESTART_LIMIT {
                    poweroff_recovery();
                }
                thread::sleep(restart_backoff(consecutive_failures));
            }
        }
    }
}

fn wait_for_child(child: libc::pid_t) -> io::Result<libc::c_int> {
    let mut status = 0;
    loop {
        let waited = unsafe { libc::waitpid(child, &mut status, 0) };
        if waited == child {
            return Ok(status);
        }
        if waited < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        return Err(io::Error::other("waitpid returned an unexpected pid"));
    }
}

fn restart_backoff(failures: u32) -> Duration {
    Duration::from_millis(BASE_BACKOFF_MS.saturating_mul(1 << failures.min(5)))
}

fn spawn_supervisor_child() -> io::Result<libc::pid_t> {
    let child = unsafe { libc::fork() };
    if child < 0 {
        return Err(io::Error::last_os_error());
    }
    if child == 0 {
        unsafe { libc::setenv(c"OZMA_SUPERVISOR_CHILD".as_ptr(), c"1".as_ptr(), 1) };
        if unsafe { libc::setsid() } < 0 {
            eprintln!("ozmad: setsid failed: {}", io::Error::last_os_error());
            unsafe { libc::_exit(111) }
        }
        supervisor();
    }
    Ok(child)
}

fn reap_orphans() {
    loop {
        let mut status = 0;
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if pid <= 0 {
            break;
        }
    }
}

const WORKLOAD_BACKEND_CONFIG: &str = "/etc/ozma/workload-backend.json";
const WORKLOAD_BACKEND_STATE: &str = "/var/lib/ozma/native-workload";
const QEMU_VM_BACKEND_CONFIG: &str = "/etc/ozma/qemu-vm-backend.json";
#[cfg(feature = "qemu-smoke")]
const QEMU_VM_BACKEND_STATE: &str = "/var/lib/ozma/qemu-vm-workloads";
const RESOURCE_BUDGET_CONFIG: &str = "/etc/ozma/resource-budget.json";
const MAX_WORKLOAD_BACKEND_CONFIG_BYTES: u64 = 1024 * 1024;
const LOG_STORE_CONFIG: &str = "/etc/ozma/log-store.json";
const LOG_STORE_STATE: &str = "/var/lib/ozma/local-logs-v1";
const MAX_LOG_STORE_CONFIG_BYTES: u64 = 4096;
const OZMAFS_PROVIDER_CONFIG: &str = "/etc/ozma/ozmafs-provider.json";
const MAX_OZMAFS_PROVIDER_CONFIG_BYTES: u64 = 4096;
const STATUS_PROFILE_CONFIG: &str = "/etc/ozma/status-profile.json";
const MAX_STATUS_PROFILE_CONFIG_BYTES: u64 = 4096;
const FORCED_KERNEL_STATUS_CONFIG: &str = "/etc/ozma/forced-kernel-status.json";
const MAX_FORCED_KERNEL_STATUS_CONFIG_BYTES: u64 = 4096;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ForcedKernelStatusConfig {
    format: u32,
    mode: String,
    #[serde(default)]
    policy_path: Option<std::path::PathBuf>,
}

#[derive(Debug, Clone)]
enum ForcedKernelStatusMode {
    Unavailable,
    Kernel { policy_path: std::path::PathBuf },
    KernelUnavailable { policy_path: std::path::PathBuf },
    KernelMappingTest { policy_path: std::path::PathBuf },
    KernelSubscription { policy_path: std::path::PathBuf },
}

fn read_forced_kernel_status_mode(
    config_path: &Path,
    expected_owner_uid: u32,
) -> io::Result<ForcedKernelStatusMode> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let parent = config_path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "forced status config has no parent",
        )
    })?;
    match std::fs::symlink_metadata(parent) {
        Ok(metadata)
            if metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == expected_owner_uid
                && metadata.mode() & 0o022 == 0 => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(ForcedKernelStatusMode::Unavailable)
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "forced status config directory is unsafe",
            ))
        }
        Err(error) => return Err(error),
    }
    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = match options.open(config_path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(ForcedKernelStatusMode::Unavailable)
        }
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != expected_owner_uid
        || metadata.mode() & 0o022 != 0
        || metadata.nlink() != 1
        || metadata.len() > MAX_FORCED_KERNEL_STATUS_CONFIG_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "forced status config must be a bounded owner-only regular file",
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_FORCED_KERNEL_STATUS_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FORCED_KERNEL_STATUS_CONFIG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "forced status config too large",
        ));
    }
    let config: ForcedKernelStatusConfig = serde_json::from_slice(&bytes).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid forced status config: {error}"),
        )
    })?;
    if config.format != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported forced status config format",
        ));
    }
    match config.mode.as_str() {
        "unavailable" => Ok(ForcedKernelStatusMode::Unavailable),
        // Selection is intentionally fail-closed until an authenticated
        // runtime source is composed. It must never fall back to userspace.
        "kernel" => Ok(ForcedKernelStatusMode::Kernel {
            policy_path: config.policy_path.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "kernel mode requires a root-owned policy_path",
                )
            })?,
        }),
        "kernel-unavailable" => Ok(ForcedKernelStatusMode::KernelUnavailable {
            policy_path: config.policy_path.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "kernel-unavailable mode requires a root-owned policy_path",
                )
            })?,
        }),
        "kernel-subscription" => Ok(ForcedKernelStatusMode::KernelSubscription {
            policy_path: config.policy_path.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "kernel-subscription requires a root-owned policy_path",
                )
            })?,
        }),
        "kernel-mapping-test" => Ok(ForcedKernelStatusMode::KernelMappingTest {
            policy_path: config.policy_path.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "kernel-mapping-test mode requires a root-owned policy_path",
                )
            })?,
        }),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown forced status mode",
        )),
    }
}
const GENERATION_MANAGEMENT_CONFIG: &str = "/etc/ozma/generation-management.json";
const GENERATION_MANAGEMENT_STATE: &str = "/var/lib/ozma/generation-management-v1/receipts.json";
const MAX_GENERATION_MANAGEMENT_CONFIG_BYTES: u64 = 4096;
const SETTINGS_CONTINUITY_POLICY_CONFIG: &str = "/etc/ozma/settings-continuity-policy.json";
const PUBLIC_HTTP_ORIGINS_CONFIG: &str = "/etc/ozma/public-http-origins.json";
const MAX_PUBLIC_HTTP_ORIGINS_CONFIG_BYTES: u64 = 16 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicHttpOriginsConfig {
    format: u32,
    origins: Vec<PublicHttpOriginConfigEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicHttpOriginConfigEntry {
    id: String,
    origin: String,
    search_path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeBackendConfig {
    format: u32,
    enabled: bool,
    uid_range: WorkloadUidRangeConfig,
    limits: ozmad::cgroup_v2::Limits,
    artifacts: Vec<StaticArtifactConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct QemuVmBackendConfig {
    format: u32,
    enabled: bool,
    artifacts: Vec<QemuVmArtifactConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct QemuVmArtifactConfig {
    qemu: PathBuf,
    kernel: PathBuf,
    initramfs: PathBuf,
    kernel_cmdline: String,
    memory_mib: u32,
    vcpus: u8,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkloadUidRangeConfig {
    start: u32,
    end: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StaticArtifactConfig {
    digest: String,
    executable: std::path::PathBuf,
    #[serde(default)]
    arguments: Vec<String>,
    #[serde(default)]
    environment: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LogStoreConfig {
    format: u32,
    enabled: bool,
    retention_per_stream: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OzmaFsProviderConfig {
    format: u32,
    provider: String,
}

enum ConfiguredItemStore {
    Local(ozmad::ozmafs::LocalItemStore),
    #[cfg(feature = "sqlite-provider")]
    Sqlite(ozmad::sqlite_item_store::SqliteItemStore),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusProfileConfig {
    format: u32,
    enabled: bool,
    profile: String,
    generation: u64,
    sequence: u64,
    captured_at_ms: u64,
    flags_v1: Vec<u8>,
    max_age_ms: u64,
}

fn read_status_profile_config(
    config_path: &Path,
    expected_owner_uid: u32,
) -> io::Result<Option<StatusProfileConfig>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let parent = config_path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "status config has no parent")
    })?;
    match std::fs::symlink_metadata(parent) {
        Ok(metadata)
            if metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == expected_owner_uid
                && metadata.mode() & 0o022 == 0 => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "status config directory must be owned and not group/world writable",
            ))
        }
        Err(error) => return Err(error),
    }
    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = match options.open(config_path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != expected_owner_uid
        || metadata.mode() & 0o022 != 0
        || metadata.nlink() != 1
        || metadata.len() > MAX_STATUS_PROFILE_CONFIG_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "status config must be a bounded owner-only regular file",
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_STATUS_PROFILE_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STATUS_PROFILE_CONFIG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "status config too large",
        ));
    }
    let config: StatusProfileConfig = serde_json::from_slice(&bytes).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid status profile config: {error}"),
        )
    })?;
    if config.format != 1
        || config.profile.is_empty()
        || config.profile.len() > 128
        || !config
            .profile
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._/-".contains(&byte))
        || config.generation == 0
        || config.sequence == 0
        || config.flags_v1.len() != 1
        || config.max_age_ms == 0
        || config.max_age_ms > 300_000
        || ozmad::status_profile::IndicatorFlags::decode(&config.flags_v1).is_err()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid status profile fields or snapshot bounds",
        ));
    }
    Ok(Some(config))
}

fn load_configured_status_provider(
    config_path: &Path,
    expected_owner_uid: u32,
) -> io::Result<Option<(ozmad::status_broker::StatusSnapshot, u64)>> {
    let Some(config) = read_status_profile_config(config_path, expected_owner_uid)? else {
        return Ok(None);
    };
    if !config.enabled {
        return Ok(None);
    }
    if unsafe { libc::geteuid() } != expected_owner_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "status provider requires the configured owner identity",
        ));
    }
    Ok(Some((
        ozmad::status_broker::StatusSnapshot {
            profile: config.profile,
            generation: config.generation,
            sequence: config.sequence,
            captured_at_ms: config.captured_at_ms,
            flags_v1: config.flags_v1,
        },
        config.max_age_ms,
    )))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GenerationManagementConfig {
    format: u32,
    enabled: bool,
    owner: String,
    app_instance: String,
    initial_generation: u64,
    plan_revision: String,
    disposition: String,
}

type ConfiguredGenerationManagement = (
    ozmad::generation_management::GenerationManager,
    ozmad::broker_services::LocalGenerationManagementGrant,
);

fn load_configured_generation_management(
    config_path: &Path,
    state_path: &Path,
    expected_owner_uid: u32,
) -> io::Result<Option<ConfiguredGenerationManagement>> {
    let Some(config) = read_generation_management_config(config_path, expected_owner_uid)? else {
        return Ok(None);
    };
    if !config.enabled {
        return Ok(None);
    }
    let disposition = match config.disposition.as_str() {
        "prepared" => ozmad::generation_management::EffectDisposition::Prepared,
        "cutover" => ozmad::generation_management::EffectDisposition::Cutover,
        "uncertain" => ozmad::generation_management::EffectDisposition::Uncertain,
        _ => return Err(invalid_generation_config("invalid local disposition")),
    };
    let binding_id = ozmad::broker_services::LocalGenerationManagementGrant::binding_id(
        &config.owner,
        &config.app_instance,
    );
    let parent = state_path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "generation state has no parent",
        )
    })?;
    let created_state_directory = match std::fs::symlink_metadata(parent) {
        Ok(_) => false,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            std::fs::create_dir(parent)?;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
            true
        }
        Err(error) => return Err(error),
    };
    let parent_metadata = std::fs::symlink_metadata(parent)?;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if !parent_metadata.is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.uid() != expected_owner_uid
        || parent_metadata.mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "generation state directory must be private and owned by configured identity",
        ));
    }
    let manager = match std::fs::symlink_metadata(state_path) {
        Ok(_) => ozmad::generation_management::GenerationManager::open_owned(
            state_path,
            expected_owner_uid,
        )
        .map_err(|error| {
            invalid_generation_config(&format!("generation journal unavailable: {error:?}"))
        })?,
        Err(error) if error.kind() == io::ErrorKind::NotFound && created_state_directory => {
            ozmad::generation_management::GenerationManager::initialize(
                state_path,
                binding_id.clone(),
                config.initial_generation,
                config.plan_revision.clone(),
            )
            .map_err(|error| {
                invalid_generation_config(&format!("generation journal unavailable: {error:?}"))
            })?
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(invalid_generation_config(
                "generation journal missing from existing state directory",
            ))
        }
        Err(error) => return Err(error),
    };
    if manager.binding_id() != binding_id || manager.selected_plan() != config.plan_revision {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "generation journal binding or selected plan differs from root policy",
        ));
    }
    let operations = [
        ozmad::broker::Operation::GenerationManagementReconcile,
        ozmad::broker::Operation::GenerationManagementInspect,
        ozmad::broker::Operation::GenerationManagementCancel,
        ozmad::broker::Operation::GenerationManagementRelease,
    ];
    let grant = ozmad::broker_services::LocalGenerationManagementGrant {
        allowed_app_instances: vec![config.app_instance],
        allowed_owners: vec![config.owner],
        allowed_operations: operations.to_vec(),
        disposition,
    };
    Ok(Some((manager, grant)))
}

fn read_generation_management_config(
    config_path: &Path,
    expected_owner_uid: u32,
) -> io::Result<Option<GenerationManagementConfig>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let parent = config_path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "generation config has no parent",
        )
    })?;
    match std::fs::symlink_metadata(parent) {
        Ok(metadata)
            if metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == expected_owner_uid
                && metadata.mode() & 0o022 == 0 => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "generation config directory is not trusted",
            ))
        }
        Err(error) => return Err(error),
    }
    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = match options.open(config_path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != expected_owner_uid
        || metadata.mode() & 0o022 != 0
        || metadata.nlink() != 1
        || metadata.len() > MAX_GENERATION_MANAGEMENT_CONFIG_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "generation config must be a bounded owned regular file",
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_GENERATION_MANAGEMENT_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_GENERATION_MANAGEMENT_CONFIG_BYTES {
        return Err(invalid_generation_config("generation config too large"));
    }
    let config: GenerationManagementConfig = serde_json::from_slice(&bytes)
        .map_err(|_| invalid_generation_config("invalid generation config"))?;
    if config.format != 1
        || config.owner.is_empty()
        || config.app_instance.is_empty()
        || config.plan_revision.is_empty()
    {
        return Err(invalid_generation_config(
            "invalid generation config fields",
        ));
    }
    Ok(Some(config))
}

fn invalid_generation_config(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

/// Select the item store only from a root-owned host configuration. An absent
/// config preserves the local file provider; invalid or unsupported explicit
/// selections never fall back to a different provider.
fn load_configured_item_store(
    config_path: &Path,
    state_dir: &Path,
    expected_owner_uid: u32,
) -> io::Result<ConfiguredItemStore> {
    let provider = read_ozmafs_provider_config(config_path, expected_owner_uid)?
        .map(|config| config.provider)
        .unwrap_or_else(|| "local".to_owned());
    match provider.as_str() {
        "local" => ozmad::ozmafs::LocalItemStore::open(state_dir.join("ozmafs-items-v1"))
            .map(ConfiguredItemStore::Local)
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("local item store unavailable: {error:?}"),
                )
            }),
        "sqlite" => {
            #[cfg(feature = "sqlite-provider")]
            {
                if unsafe { libc::geteuid() } != expected_owner_uid {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "SQLite item provider requires the configured owner identity",
                    ));
                }
                let sqlite_dir = state_dir.join("ozmafs-sqlite-v1");
                ensure_private_item_store_directory(&sqlite_dir, expected_owner_uid)?;
                ozmad::sqlite_item_store::SqliteItemStore::open(sqlite_dir.join("items.sqlite"))
                    .map(ConfiguredItemStore::Sqlite)
                    .map_err(|error| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("SQLite item store unavailable: {error:?}"),
                        )
                    })
            }
            #[cfg(not(feature = "sqlite-provider"))]
            {
                let _ = state_dir;
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "SQLite item provider was selected but this build lacks sqlite-provider",
                ))
            }
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported OzmaFS item provider",
        )),
    }
}

#[cfg(feature = "sqlite-provider")]
fn ensure_private_item_store_directory(path: &Path, expected_owner_uid: u32) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    match std::fs::symlink_metadata(path) {
        Ok(metadata)
            if metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == expected_owner_uid
                && metadata.mode() & 0o7777 == 0o700 =>
        {
            Ok(())
        }
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SQLite item-store directory must be an owned private directory",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            builder.create(path)?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
            let metadata = std::fs::symlink_metadata(path)?;
            if !metadata.is_dir()
                || metadata.file_type().is_symlink()
                || metadata.uid() != expected_owner_uid
                || metadata.mode() & 0o7777 != 0o700
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "created SQLite item-store directory is not private",
                ));
            }
            Ok(())
        }
        Err(error) => Err(error),
    }
}

fn read_ozmafs_provider_config(
    config_path: &Path,
    expected_owner_uid: u32,
) -> io::Result<Option<OzmaFsProviderConfig>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let parent = config_path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "OzmaFS config has no parent")
    })?;
    match std::fs::symlink_metadata(parent) {
        Ok(metadata)
            if metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == expected_owner_uid
                && metadata.mode() & 0o022 == 0 => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "OzmaFS config directory must be owned and not group/world writable",
            ))
        }
        Err(error) => return Err(error),
    }

    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = match options.open(config_path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != expected_owner_uid
        || metadata.mode() & 0o022 != 0
        || metadata.nlink() != 1
        || metadata.len() > MAX_OZMAFS_PROVIDER_CONFIG_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "OzmaFS config must be a bounded owned regular file",
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_OZMAFS_PROVIDER_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_OZMAFS_PROVIDER_CONFIG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "OzmaFS config too large",
        ));
    }
    let config: OzmaFsProviderConfig = serde_json::from_slice(&bytes).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid OzmaFS provider config: {error}"),
        )
    })?;
    if config.format != 1 || !matches!(config.provider.as_str(), "local" | "sqlite") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported OzmaFS provider config format or provider",
        ));
    }
    Ok(Some(config))
}

/// Activate the local log provider only when an explicit, root-owned config
/// opts in. The store is opened before the listener is exposed; any config,
/// lock, or recovery error leaves the caller without a provider.
fn load_configured_log_store(
    config_path: &Path,
    state_path: &Path,
    expected_owner_uid: u32,
) -> io::Result<Option<ozmad::ozma_log::LocalLogStore>> {
    let Some(config) = read_log_store_config(config_path, expected_owner_uid)? else {
        return Ok(None);
    };
    if !config.enabled {
        return Ok(None);
    }
    if unsafe { libc::geteuid() } != expected_owner_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "configured local log provider requires the configured owner identity",
        ));
    }
    ozmad::ozma_log::LocalLogStore::open(state_path, config.retention_per_stream)
        .map(Some)
        .map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("log store unavailable: {error:?}"),
            )
        })
}

fn read_log_store_config(
    config_path: &Path,
    expected_owner_uid: u32,
) -> io::Result<Option<LogStoreConfig>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let parent_path = config_path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "log config has no parent"))?;
    match std::fs::symlink_metadata(parent_path) {
        Ok(metadata)
            if metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == expected_owner_uid
                && metadata.mode() & 0o022 == 0 => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "log config directory must be owned and not group/world writable",
            ))
        }
        Err(error) => return Err(error),
    }

    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = match options.open(config_path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != expected_owner_uid
        || metadata.mode() & 0o022 != 0
        || metadata.nlink() != 1
        || metadata.len() > MAX_LOG_STORE_CONFIG_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "log config must be a bounded owned regular file",
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_LOG_STORE_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_LOG_STORE_CONFIG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "log config too large",
        ));
    }
    let config: LogStoreConfig = serde_json::from_slice(&bytes).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid log config: {error}"),
        )
    })?;
    if config.format != 1 || config.retention_per_stream == 0 || config.retention_per_stream > 256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported log config format or retention limit",
        ));
    }
    Ok(Some(config))
}

fn read_public_http_origins_config(
    config_path: &Path,
    expected_owner_uid: u32,
) -> io::Result<Option<Vec<ozmad::ozmafs_http::PublicHttpOrigin>>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let parent_path = config_path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "public HTTP config has no parent",
        )
    })?;
    match std::fs::symlink_metadata(parent_path) {
        Ok(metadata)
            if metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == expected_owner_uid
                && metadata.mode() & 0o022 == 0 => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "public HTTP config directory must be owned and not group/world writable",
            ))
        }
        Err(error) => return Err(error),
    }
    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = match options.open(config_path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != expected_owner_uid
        || metadata.mode() & 0o022 != 0
        || metadata.nlink() != 1
        || metadata.len() > MAX_PUBLIC_HTTP_ORIGINS_CONFIG_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "public HTTP config must be a bounded owned regular file",
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_PUBLIC_HTTP_ORIGINS_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_PUBLIC_HTTP_ORIGINS_CONFIG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "public HTTP config too large",
        ));
    }
    let config: PublicHttpOriginsConfig = serde_json::from_slice(&bytes).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid public HTTP config: {error}"),
        )
    })?;
    if config.format != 1 || config.origins.is_empty() || config.origins.len() > 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported public HTTP config format or origin count",
        ));
    }
    let mut origins = Vec::with_capacity(config.origins.len());
    for entry in config.origins {
        let origin =
            ozmad::ozmafs_http::PublicHttpOrigin::new(entry.id, entry.origin, entry.search_path)
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid public HTTP origin or search path",
                    )
                })?;
        if origins
            .iter()
            .any(|prior: &ozmad::ozmafs_http::PublicHttpOrigin| prior.id() == origin.id())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "duplicate public HTTP origin id",
            ));
        }
        origins.push(origin);
    }
    Ok(Some(origins))
}

fn load_configured_workload_backend() -> io::Result<Option<native_process::NativeProcessBackend>> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Path;

    let Some(config) = read_native_backend_config(Path::new(WORKLOAD_BACKEND_CONFIG), 0)? else {
        return Ok(None);
    };
    if !config.enabled {
        return Ok(None);
    }
    if unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "configured native workload backend requires root",
        ));
    }

    let mut registry = native_process::ArtifactRegistry::new(0);
    for artifact in config.artifacts {
        let registered = native_process::RegisteredArtifact::new(
            artifact.digest,
            artifact.executable,
            artifact.arguments,
            artifact.environment,
        )
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        registered
            .verify(0)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        registry
            .register(registered)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    }

    let state_dir = Path::new(WORKLOAD_BACKEND_STATE);
    ensure_trusted_state_directory(state_dir)?;
    let state_metadata = std::fs::symlink_metadata(state_dir)?;
    if !state_metadata.is_dir()
        || state_metadata.file_type().is_symlink()
        || state_metadata.uid() != 0
        || state_metadata.mode() & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "native workload state directory must be a private root-owned directory",
        ));
    }
    std::fs::set_permissions(state_dir, std::fs::Permissions::from_mode(0o700))?;
    let uid_allocator = ozmad::cgroup_v2::WorkloadUidAllocator::open(
        state_dir.join("uid-assignments.json"),
        config.uid_range.start,
        config.uid_range.end,
        0,
    )?;
    let manager =
        ozmad::cgroup_v2::CgroupManager::open_delegated("/sys/fs/cgroup/ozma-workloads", 0)?;
    native_process::NativeProcessBackend::open_with_cgroups(
        state_dir.join("native-journal.json"),
        registry,
        manager,
        uid_allocator,
        config.limits,
    )
    .map(Some)
    .map_err(|error| io::Error::other(error.to_string()))
}

fn load_configured_qemu_vm_backend(
) -> io::Result<Option<ozmad::qemu_workload_backend::QemuVmWorkloadBackend>> {
    // The qemu-smoke build can point its development backend at an isolated
    // test root. Production builds always use the fixed system paths below.
    #[cfg(feature = "qemu-smoke")]
    let config_path = env::var_os("OZMA_QEMU_VM_BACKEND_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(QEMU_VM_BACKEND_CONFIG));
    #[cfg(not(feature = "qemu-smoke"))]
    let config_path = PathBuf::from(QEMU_VM_BACKEND_CONFIG);

    #[cfg(not(feature = "qemu-smoke"))]
    {
        if read_qemu_vm_backend_config(&config_path, 0)?.is_some_and(|config| config.enabled) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "QEMU VM workload backend is available only in qemu-smoke development builds",
            ));
        }
        Ok(None)
    }

    #[cfg(feature = "qemu-smoke")]
    {
        use std::os::unix::fs::PermissionsExt;

        if unsafe { libc::geteuid() } != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "configured QEMU VM workload backend requires root",
            ));
        }
        let Some(config) = read_qemu_vm_backend_config(&config_path, 0)? else {
            return Ok(None);
        };
        if !config.enabled {
            return Ok(None);
        }

        let state_dir = env::var_os("OZMA_QEMU_VM_BACKEND_STATE")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(QEMU_VM_BACKEND_STATE));
        ensure_trusted_state_directory(&state_dir)?;
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700))?;
        let mut artifacts = Vec::with_capacity(config.artifacts.len());
        for entry in config.artifacts {
            let artifact = ozmad::qemu_workload_backend::QemuVmArtifact::new(
                ozmad::qemu_guest_manager::QemuGuestConfig {
                    id: "config-validation-only".into(),
                    qemu: entry.qemu,
                    kernel: entry.kernel,
                    initramfs: entry.initramfs,
                    state_root: state_dir.to_path_buf(),
                    kernel_cmdline: entry.kernel_cmdline,
                    memory_mib: entry.memory_mib,
                    vcpus: entry.vcpus,
                },
            )
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            artifacts.push(artifact);
        }
        ozmad::qemu_workload_backend::QemuVmWorkloadBackend::open(
            state_dir.join("workloads-v1.json"),
            artifacts,
        )
        .map(Some)
        .map_err(|error| io::Error::other(error.to_string()))
    }
}

fn load_supervisor_workload_backend() -> io::Result<(
    Box<dyn workload::WorkloadBackend + Send>,
    &'static str,
    bool,
)> {
    let native = load_configured_workload_backend()?
        .map(|backend| Box::new(backend) as Box<dyn workload::WorkloadBackend + Send>);
    let qemu = load_configured_qemu_vm_backend()?
        .map(|backend| Box::new(backend) as Box<dyn workload::WorkloadBackend + Send>);
    select_supervisor_workload_backend(native, qemu)
}

fn select_supervisor_workload_backend(
    native: Option<Box<dyn workload::WorkloadBackend + Send>>,
    qemu: Option<Box<dyn workload::WorkloadBackend + Send>>,
) -> io::Result<(
    Box<dyn workload::WorkloadBackend + Send>,
    &'static str,
    bool,
)> {
    match (native, qemu) {
        (Some(_), Some(_)) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "native and QEMU VM workload backends cannot both be enabled",
        )),
        (Some(backend), None) => Ok((backend, "native_process_cgroup_v2", true)),
        (None, Some(backend)) => Ok((backend, "qemu_vm_development", false)),
        (None, None) => Ok((
            Box::new(workload::UnavailableBackend),
            "unconfigured",
            false,
        )),
    }
}

fn read_qemu_vm_backend_config(
    config_path: &Path,
    expected_owner_uid: u32,
) -> io::Result<Option<QemuVmBackendConfig>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let parent_path = config_path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "config path has no parent"))?;
    match std::fs::symlink_metadata(parent_path) {
        Ok(metadata)
            if metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == expected_owner_uid
                && metadata.mode() & 0o022 == 0 => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "QEMU VM config directory must be root-owned and not group/world writable",
            ))
        }
        Err(error) => return Err(error),
    }
    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = match options.open(config_path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != expected_owner_uid
        || metadata.mode() & 0o022 != 0
        || metadata.nlink() != 1
        || metadata.len() > MAX_WORKLOAD_BACKEND_CONFIG_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "QEMU VM config must be a bounded root-owned regular file",
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_WORKLOAD_BACKEND_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_WORKLOAD_BACKEND_CONFIG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "QEMU VM config too large",
        ));
    }
    let config: QemuVmBackendConfig = serde_json::from_slice(&bytes).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid QEMU VM config: {error}"),
        )
    })?;
    if config.format != 1
        || config.artifacts.len() > 32
        || (config.enabled && config.artifacts.is_empty())
        || config.artifacts.iter().any(|artifact| {
            !artifact.qemu.is_absolute()
                || !artifact.kernel.is_absolute()
                || !artifact.initramfs.is_absolute()
                || artifact.kernel_cmdline.len() > 4096
                || artifact.kernel_cmdline.as_bytes().contains(&0)
                || !(64..=4096).contains(&artifact.memory_mib)
                || !(1..=8).contains(&artifact.vcpus)
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported QEMU VM config format or values",
        ));
    }
    Ok(Some(config))
}

fn load_runtime_admission(
    state_dir: &Path,
    storage_pool_policies: Option<&[ozmad::linux_storage_discovery::StoragePoolPolicy]>,
) -> Option<ozmad::admission::LocalAdmissionController<ozmad::broker_runtime::RuntimeMonotonicClock>>
{
    use ozmad::admission::{CapacityObservation, EnforcementStrength, ResourceDimension};
    use std::collections::BTreeMap;

    let observer = ozmad::linux_resource_observer::CgroupV2ResourceObserver::new(
        "/sys/fs/cgroup/ozma-workloads",
        0,
    );
    // Configured budgets are bounded operator policy ceilings, not an
    // estimate of remaining host headroom. The observer applies/readbacks
    // them only beneath a validated delegated cgroup-v2 subtree.
    let observed = observer.apply_budget_config(RESOURCE_BUDGET_CONFIG, 0);
    let required = [
        ResourceDimension::CpuMillis,
        ResourceDimension::MemoryBytes,
        ResourceDimension::ProcessCount,
    ];
    if !required.iter().all(|dimension| {
        observed.resources.get(dimension).is_some_and(|reading| {
            matches!(reading.capacity, CapacityObservation::Known(_))
                && reading.enforcement == EnforcementStrength::Hard
        })
    }) {
        eprintln!("ozmad: resource budget or cgroup observation unavailable; app workload admission denied");
        return None;
    }

    let mut enforcement = observed
        .resources
        .iter()
        .map(|(dimension, reading)| (*dimension, reading.enforcement))
        .collect::<BTreeMap<_, _>>();
    if storage_pool_policies.is_some_and(|policies| !policies.is_empty()) {
        // statvfs supplies a read-only capacity observation. The local
        // reservation does not enforce filesystem quotas or writes, so the
        // strongest claim this development adapter can honestly report is
        // ObserveOnly.
        enforcement.insert(
            ResourceDimension::StorageBytes,
            ozmad::admission::EnforcementStrength::ObserveOnly,
        );
    }
    let clock = ozmad::broker_runtime::RuntimeMonotonicClock::new();
    let mut controller = match ozmad::admission::LocalAdmissionController::open_persistent(
        state_dir.join("admission-v1.json"),
        clock,
        enforcement,
    ) {
        Ok(controller) => controller,
        Err(error) => {
            eprintln!("ozmad: durable workload admission unavailable; app workload admission denied: {error}");
            return None;
        }
    };
    let observations = [
        ResourceDimension::CpuMillis,
        ResourceDimension::MemoryBytes,
        ResourceDimension::ProcessCount,
        ResourceDimension::StorageBytes,
    ]
    .into_iter()
    .map(|dimension| {
        let capacity = observed
            .resources
            .get(&dimension)
            .map(|reading| reading.capacity)
            .unwrap_or(CapacityObservation::Unknown(
                ozmad::admission::UnknownCapacityReason::NotObserved,
            ));
        (dimension, capacity)
    })
    .collect();
    let revision = controller.revision();
    if let Err(error) = controller.update_observations(revision, observations) {
        eprintln!("ozmad: workload observation persistence failed; app workload admission denied: {error}");
        return None;
    }
    if storage_pool_policies.is_some_and(|policies| !policies.is_empty()) {
        let collector =
            ozmad::linux_storage_discovery::ConfiguredLinuxStorageSnapshotCollector::new(
                "/sys",
                "/proc",
                ozmad::linux_storage_discovery::ReadOnlyStatvfsSampleSource,
            );
        let now_unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|duration| u64::try_from(duration.as_millis()).ok())
            .unwrap_or(0);
        if let Err(error) = ozmad::broker_runtime::refresh_storage_pool_observations(
            &mut controller,
            storage_pool_policies,
            &collector,
            now_unix_ms,
            ozmad::admission::MonotonicClock::now_ms(&clock),
        ) {
            eprintln!("ozmad: configured storage observations unavailable; storage remains fail-closed: {error}");
        }
    }
    controller
        .snapshot()
        .ok()
        .filter(|snapshot| {
            required.iter().all(|dimension| {
                matches!(
                    snapshot.observed.get(dimension),
                    Some(CapacityObservation::Known(_))
                ) && snapshot.enforcement.get(dimension) == Some(&EnforcementStrength::Hard)
            })
        })
        .map(|_| controller)
}

fn read_native_backend_config(
    config_path: &std::path::Path,
    expected_owner_uid: u32,
) -> io::Result<Option<NativeBackendConfig>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let parent_path = config_path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "config path has no parent"))?;
    match std::fs::symlink_metadata(parent_path) {
        Ok(metadata)
            if metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == expected_owner_uid
                && metadata.mode() & 0o022 == 0 => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "workload config directory must be root-owned and not group/world writable",
            ))
        }
        Err(error) => return Err(error),
    }
    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = match options.open(config_path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != expected_owner_uid
        || metadata.mode() & 0o022 != 0
        || metadata.nlink() != 1
        || metadata.len() > MAX_WORKLOAD_BACKEND_CONFIG_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "workload config must be a bounded root-owned regular file",
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_WORKLOAD_BACKEND_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_WORKLOAD_BACKEND_CONFIG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "workload config too large",
        ));
    }
    let config: NativeBackendConfig = serde_json::from_slice(&bytes).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid workload config: {error}"),
        )
    })?;
    if config.format != 1 || config.artifacts.is_empty() || config.artifacts.len() > 128 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported workload config format or artifact count",
        ));
    }
    config
        .limits
        .validate()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let start = config.uid_range.start;
    let end = config.uid_range.end;
    if start < 10_000
        || end < start
        || end == u32::MAX
        || (start..=end).contains(&65_534)
        || end as u64 - start as u64 > 65_535
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid reserved workload UID/GID range",
        ));
    }
    Ok(Some(config))
}

fn ensure_trusted_state_directory(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};

    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Supervisor state directory must be absolute",
        ));
    }
    let owner_uid = unsafe { libc::geteuid() };
    let mut current = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir => continue,
            Component::Normal(name) => current.push(name),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Supervisor state path must not contain parent or prefix components",
                ))
            }
        }
        match std::fs::symlink_metadata(&current) {
            Ok(metadata)
                if metadata.is_dir()
                    && !metadata.file_type().is_symlink()
                    && metadata.uid() == owner_uid
                    && metadata.mode() & 0o022 == 0 => {}
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Supervisor state path contains an untrusted directory",
                ))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let mut builder = std::fs::DirBuilder::new();
                builder.mode(0o700);
                builder.create(&current)?;
                let metadata = std::fs::symlink_metadata(&current)?;
                if !metadata.is_dir()
                    || metadata.file_type().is_symlink()
                    || metadata.uid() != owner_uid
                    || metadata.mode() & 0o022 != 0
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "created Supervisor state directory is unsafe",
                    ));
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn run_supervisor() -> io::Result<()> {
    let state_dir = env::var("OZMA_STATE_DIR").unwrap_or_else(|_| "/var/lib/ozma".into());
    ensure_trusted_state_directory(Path::new(&state_dir))?;
    #[cfg(feature = "qemu-smoke")]
    if let Some(report) = qemu_update_transaction::apply_fallback_outcome_from_root_policy()? {
        eprintln!(
            "ozmad: update transaction fallback active={} rejected_trial={} attempt={} revision={}",
            report.active_generation,
            report.trial_outcome.generation_id,
            report.trial_outcome.boot_attempt_id,
            report.journal_revision,
        );
    }
    let workload_store_path = Path::new(&state_dir).join("workloads-v1.json");
    let mut workload_store = workload::LocalWorkloadStore::open(workload_store_path)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let desired_workloads = workload_store.snapshot().iter().count();
    // The backend is selected only by root-owned configuration. App-owned
    // desired records are never startup-reconciled; broker admission handles
    // targeted mutations only when a verified capacity budget is also ready.
    let (mut workload_backend, workload_backend_name, native_backend_selected) =
        match load_supervisor_workload_backend() {
            Ok(backend) => backend,
            Err(error) => {
                eprintln!("ozmad: workload backend config rejected; launches disabled: {error}");
                (
                    Box::new(workload::UnavailableBackend)
                        as Box<dyn workload::WorkloadBackend + Send>,
                    "configuration_rejected",
                    false,
                )
            }
        };
    if let Err(error) =
        workload::reconcile_system_owned_once(&mut workload_store, &mut *workload_backend)
    {
        // Desired state remains durable. Until a backend advertises every
        // hard requirement, reconciliation records a denial and performs
        // no launch.
        eprintln!("ozmad: workload reconcile deferred: {error}");
    }
    if !workload_store.snapshot().all_system_owned() {
        eprintln!(
            "ozmad: app-owned desired work is held for authenticated admission reconciliation"
        );
    }
    let provisioning_node_id = match seed::read_seed() {
        Ok(seed) => {
            let summary = seed::ProvisioningSummary::from(&seed);
            println!("ozmad: provisioning seed parsed {summary:?}");
            let provisioning_node_id = seed.provisioning.node_name.clone();
            let mut enrollment = EnrollmentState::default();
            enrollment
                .begin(BeginEnrollment {
                    identity: EnrollmentIdentity {
                        node_id: NodeId(seed.provisioning.node_name),
                        public_key_fingerprint: PublicKeyFingerprint("unbound-unenrolled".into()),
                    },
                })
                .map_err(|error| {
                    io::Error::new(io::ErrorKind::InvalidData, format!("{error:?}"))
                })?;
            println!("ozmad: mesh enrollment state={enrollment:?}");
            Some(provisioning_node_id)
        }
        Err(seed::SeedReadError::Io { source, file })
            if source.kind() == io::ErrorKind::NotFound =>
        {
            eprintln!("ozmad: no provisioning seed ({file}); node remains unprovisioned");
            None
        }
        Err(error) => return Err(io::Error::new(io::ErrorKind::InvalidData, error)),
    };
    let mesh_membership_authority = provisioning_node_id.as_deref().and_then(|node_id| {
        match ozmad::mesh_runtime_policy::RootPinnedMeshRuntime::load_root_owned(
            Path::new(&state_dir),
            node_id,
            std::time::SystemTime::now(),
        ) {
            Ok(authority) => {
                eprintln!("ozmad: root-pinned mesh membership verified; lifecycle effects remain disabled");
                Some(authority)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => {
                eprintln!("ozmad: root-pinned mesh membership unavailable; O1 effects remain disabled: {error}");
                None
            }
        }
    });
    let (o1_revocation_updates, o1_revocation_update_sender) = if mesh_membership_authority
        .is_some()
    {
        match ozmad::o1_revocation_update::bounded_o1_revocation_update_queue(
            ozmad::o1_revocation_update::MAX_O1_REVOCATION_UPDATE_QUEUE_CAPACITY,
        ) {
            Ok((sender, owner)) => (Some(owner), Some(sender)),
            Err(error) => {
                eprintln!(
                        "ozmad: O1 revocation feed queue unavailable; membership will expire closed: {error:?}"
                    );
                (None, None)
            }
        }
    } else {
        (None, None)
    };
    let state = format!("{state_dir}/supervisor-state.json");
    let mut state = load_state(&state)?;
    state.supervisor_generation += 1;
    store_state(&format!("{state_dir}/supervisor-state.json"), &state)?;
    #[cfg(feature = "qemu-smoke")]
    if env::var_os("OZMA_QEMU_SMOKE_EXIT_ONCE").is_some() && state.supervisor_generation == 1 {
        eprintln!("ozmad: qemu-smoke requested first supervisor exit");
        unsafe { libc::_exit(42) }
    }
    if let Some(intent_path) = env::var_os("OZMA_CORE_GENERATION_INTENT") {
        let selector = match env::var("OZMA_CORE_GENERATION_ALGORITHM") {
            Ok(algorithm) => Some(algorithm),
            Err(env::VarError::NotPresent) => None,
            Err(env::VarError::NotUnicode(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "generation signature algorithm is not valid Unicode",
                ));
            }
        };
        let algorithm = select_core_generation_algorithm(selector.as_deref())?;
        let public_key = env::var("OZMA_CORE_GENERATION_PUBLIC_KEY").map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "missing pinned generation key")
        })?;
        let report = verify_generation_intent(&intent_path, algorithm, &public_key)?;
        println!(
            "ozmad: generation-intent algorithm={algorithm} valid={} digest={}",
            report.valid, report.digest,
        );
    }
    println!(
        "ozmad: reconcile generation={} desired_workloads={} workload_backend={workload_backend_name}",
        state.supervisor_generation, desired_workloads,
    );
    io::stdout().flush()?;

    // The runtime listener composes health, settings, and workload routes with
    // the durable session registry. A root-owned optional app catalog may
    // populate it through the recovered launcher; missing or rejected config
    // disables app sessions while keeping health available.
    let listener_shutdown = Arc::new(AtomicBool::new(false));
    let listener_thread_shutdown = Arc::clone(&listener_shutdown);
    let (listener_status_tx, listener_status_rx) = std::sync::mpsc::channel();
    let listener_generation = state.supervisor_generation;
    let state_dir_for_listener = state_dir.clone();
    let listener_spawn = thread::Builder::new()
        .name("ozmad-local-broker".into())
        .spawn(move || {
            let storage_pool_policies = match
                ozmad::broker_runtime::load_root_storage_pool_policies(
                    Path::new(ozmad::broker_runtime::STORAGE_POOL_POLICY_CONFIG),
                    0,
                ) {
                Ok(policies) => policies,
                Err(error) => {
                    eprintln!("ozmad-broker: storage pool policy rejected; storage observations remain unknown: {error}");
                    None
                }
            };
            let mut admission = if native_backend_selected {
                load_runtime_admission(
                    Path::new(&state_dir_for_listener),
                    storage_pool_policies.as_deref(),
                )
            } else {
                None
            };
            let settings_instance_continuity = match
                ozmad::broker_runtime::load_settings_continuity_policy(
                    Path::new(SETTINGS_CONTINUITY_POLICY_CONFIG),
                    0,
                ) {
                Ok(enabled) => enabled,
                Err(error) => {
                    eprintln!("ozmad-broker: Core settings continuity policy rejected; keeping continuity disabled: {error}");
                    false
                }
            };
            let storage_scope_resolver = match
                ozmad::broker_runtime::load_root_workload_storage_scope_resolver(
                    Path::new(ozmad::broker_runtime::WORKLOAD_STORAGE_SCOPE_CONFIG),
                    0,
                ) {
                Ok(resolver) => resolver,
                Err(error) => {
                    eprintln!("ozmad-broker: root workload storage scope config rejected; storage workload admission remains denied: {error}");
                    None
                }
            };
            let session_path = Path::new(&state_dir_for_listener).join("app-sessions-v1.json");
            let sessions = match ozmad::app_session::SessionAuthority::open_durable(
                &session_path,
                unsafe { libc::geteuid() },
            ) {
                Ok(sessions) => sessions,
                Err(error) => {
                    eprintln!("ozmad-broker: durable app registry unavailable; app routes remain denied: {error:?}");
                    ozmad::app_session::SessionAuthority::unavailable()
                }
            };
            let settings_path = Path::new(&state_dir_for_listener).join("private-settings-v1.json");
            let mut settings = match ozmad::private_settings::PrivateSettingsStore::open(settings_path) {
                Ok(settings) => settings,
                Err(error) => {
                    eprintln!("ozmad-broker: private settings provider unavailable; retaining health-only listener: {error:?}");
                    sessions.disable();
                    if let Err(error) = broker_health::run_local_health_listener(
                        &listener_thread_shutdown,
                        listener_generation,
                        desired_workloads,
                        workload_backend_name,
                    ) {
                        let _ = listener_status_tx.send(error.to_string());
                    }
                    return;
                }
            };
            let mut item_store = None;
            #[cfg(feature = "sqlite-provider")]
            let mut sqlite_item_store = None;
            match load_configured_item_store(
                Path::new(OZMAFS_PROVIDER_CONFIG),
                Path::new(&state_dir_for_listener),
                unsafe { libc::geteuid() },
            ) {
                Ok(ConfiguredItemStore::Local(store)) => item_store = Some(store),
                #[cfg(feature = "sqlite-provider")]
                Ok(ConfiguredItemStore::Sqlite(store)) => sqlite_item_store = Some(store),
                Err(error) => {
                    eprintln!("ozmad-broker: OzmaFS item provider unavailable; item routes remain unavailable: {error}");
                }
            }
            let lease_state_path = Path::new(&state_dir_for_listener).join("ozmafs-leases-v1");
            let durable_open_leases =
                match ozmad::ozmafs::DurableOpenLeaseManager::open(lease_state_path, 1024) {
                    Ok(manager) => Some(Arc::new(Mutex::new(manager))),
                    Err(error) => {
                        eprintln!("ozmad-broker: durable open-lease provider unavailable; lease access remains unavailable: {error:?}");
                        None
                    }
                };
            #[cfg(feature = "sqlite-provider")]
            let sqlite_open_leases = if sqlite_item_store.is_some() {
                match ozmad::sqlite_item_store::SqliteOpenLeaseManager::new(1024) {
                    Ok(manager) => Some(Arc::new(Mutex::new(manager))),
                    Err(error) => {
                        eprintln!("ozmad-broker: SQLite open-lease manager unavailable; SQLite lease routes remain unavailable: {error:?}");
                        None
                    }
                }
            } else {
                None
            };
            let residency_cache = if item_store.is_some() {
                match ozmad::ozmafs_residency::LocalResidencyCache::new(
                    64 * 1024 * 1024,
                    16 * 1024 * 1024,
                    1024,
                ) {
                    Ok(cache) => Some(Arc::new(Mutex::new(cache))),
                    Err(error) => {
                        eprintln!("ozmad-broker: local residency cache unavailable: {error:?}");
                        None
                    }
                }
            } else {
                None
            };
            let collaboration_sessions = match ozmad::ozmafs_collaboration::CollaborationSessions::new(256) {
                Ok(sessions) => Some(Arc::new(Mutex::new(sessions))),
                Err(error) => {
                    eprintln!("ozmad-broker: FS7 session provider unavailable: {error:?}");
                    None
                }
            };
            let mut collaboration_capabilities_ready =
                item_store.is_some() && collaboration_sessions.is_some();
            let mut log_store = match load_configured_log_store(
                Path::new(LOG_STORE_CONFIG),
                Path::new(LOG_STORE_STATE),
                0,
            ) {
                Ok(store) => store,
                Err(error) => {
                    eprintln!("ozmad-broker: local log provider unavailable; log routes remain unavailable: {error}");
                    None
                }
            };
            let configured_generation = match load_configured_generation_management(
                Path::new(GENERATION_MANAGEMENT_CONFIG),
                Path::new(GENERATION_MANAGEMENT_STATE),
                0,
            ) {
                Ok(configured) => configured,
                Err(error) => {
                    eprintln!("ozmad-broker: generation-management provider unavailable; routes remain unavailable: {error}");
                    None
                }
            };
            let (mut generation_manager, generation_policy) = match configured_generation {
                Some((manager, grant)) => (Some(manager), Some(
                    ozmad::broker_runtime::RuntimeGenerationPolicy::from_local_grant(grant),
                )),
                None => (None, None),
            };
            let mut status_handler: Option<
                Box<dyn ozmad::broker::RequestHandler<ozmad::broker_runtime::RuntimeContext>>,
            > = match load_configured_status_provider(
                Path::new(STATUS_PROFILE_CONFIG),
                unsafe { libc::geteuid() },
            ) {
                Ok(Some((snapshot, max_age_ms))) => {
                    let policy = ozmad::broker_runtime::RuntimeStatusPolicy::new(
                        snapshot.profile.clone(),
                    );
                    #[cfg(feature = "qemu-smoke")]
                    let configured = ozmad::status_broker::StatusProfileBrokerService::with_provider(
                        policy,
                        ozmad::status_broker::SimulatedStatusProvider::new(snapshot),
                        max_age_ms,
                    );
                    #[cfg(not(feature = "qemu-smoke"))]
                    let configured = ozmad::status_broker::StatusProfileBrokerService::new(
                        policy, snapshot, max_age_ms,
                    );
                    match configured {
                        Ok(handler) => {
                            eprintln!(
                                "ozmad-broker: status_provider_classification={}",
                                handler.provider_classification()
                            );
                            Some(Box::new(handler))
                        }
                        Err(error) => {
                            eprintln!("ozmad-broker: status provider config invalid; status route unavailable: {error:?}");
                            None
                        }
                    }
                }
                Ok(None) => None,
                Err(error) => {
                    eprintln!("ozmad-broker: status provider unavailable: {error}");
                    None
                }
            };
            let forced_status_mode = match read_forced_kernel_status_mode(
                Path::new(FORCED_KERNEL_STATUS_CONFIG),
                unsafe { libc::geteuid() },
            ) {
                Ok(mode) => mode,
                Err(error) => {
                    eprintln!(
                        "ozmad-broker: forced status selection rejected; status route unavailable: {error}"
                    );
                    ForcedKernelStatusMode::Kernel {
                        policy_path: Path::new("/etc/ozma/kernel-quic-status.json").to_path_buf(),
                    }
                }
            };
            let mut mapped_status_handler: Option<
                Box<dyn ozmad::broker::RequestHandler<ozmad::broker_runtime::RuntimeContext>>,
            > = None;
            #[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
            let mut subscription = None;
            if let ForcedKernelStatusMode::Kernel { policy_path } = forced_status_mode {
                // Never retain the ordinary provider while forced mode is
                // selected; only a successfully composed kernel handler may
                // replace this fail-closed state.
                status_handler = None;
                #[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
                match ozmad::broker_runtime::load_development_kernel_status_components(
                    policy_path,
                    unsafe { libc::geteuid() },
                )
                .and_then(|(policy, source)| {
                    ozmad::forced_kernel_status_broker::ForcedKernelStatusBrokerService::with_source(
                        policy, source, 300_000,
                    )
                }) {
                    Ok(handler) => {
                        eprintln!(
                            "ozmad-broker: forced kernel status handler installed (development-only)"
                        );
                        status_handler = Some(Box::new(handler));
                    }
                    Err(error) => eprintln!(
                        "ozmad-broker: forced kernel status handler unavailable: {error:?}"
                    ),
                }
                #[cfg(not(all(feature = "kernel-quic-helper", target_os = "linux")))]
                let _ = policy_path;
                eprintln!(
                    "ozmad-broker: forced kernel status selected; userspace fallback is disabled"
                );
            } else if let ForcedKernelStatusMode::KernelUnavailable { policy_path } =
                forced_status_mode
            {
                status_handler = None;
                #[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
                match ozmad::broker_runtime::load_unavailable_kernel_status_components(
                    policy_path,
                    unsafe { libc::geteuid() },
                )
                .and_then(|(policy, source)| {
                    ozmad::forced_kernel_status_broker::ForcedKernelStatusBrokerService::with_source(
                        policy, source, 300_000,
                    )
                }) {
                    Ok(handler) => {
                        eprintln!("ozmad-broker: forced kernel unavailable-source handler installed (development-only)");
                        status_handler = Some(Box::new(handler));
                    }
                    Err(error) => eprintln!(
                        "ozmad-broker: forced kernel unavailable-source handler unavailable: {error:?}"
                    ),
                }
                #[cfg(not(all(feature = "kernel-quic-helper", target_os = "linux")))]
                let _ = policy_path;
                eprintln!(
                    "ozmad-broker: forced kernel status selected; userspace fallback is disabled"
                );
            } else if let ForcedKernelStatusMode::KernelSubscription { policy_path } = forced_status_mode {
                status_handler = None;
                #[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
                {
                    let ready = ozmad::mapping_bootstrap_broker::MappingReadyRegistry::default();
                    let uid = unsafe { libc::geteuid() };
                    match ozmad::broker_runtime::mapped_status_handler(policy_path.clone(), uid, ready.clone()) {
                        Ok(handler) => {
                            mapped_status_handler = Some(Box::new(handler));
                            subscription = Some((policy_path, ready));
                        }
                        Err(error) => eprintln!("ozmad-broker: subscription disabled: {error:?}"),
                    }
                }
                #[cfg(not(all(feature = "kernel-quic-helper", target_os = "linux")))]
                let _ = policy_path;
            } else if let ForcedKernelStatusMode::KernelMappingTest { policy_path } =
                forced_status_mode
            {
                status_handler = None;
                #[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
                match ozmad::broker_runtime::load_development_mapped_kernel_status_handler(
                    policy_path,
                    unsafe { libc::geteuid() },
                ) {
                    Ok(handler) => {
                        eprintln!("ozmad-broker: forced kernel mapping-gated status handler installed (development-only)");
                        mapped_status_handler = Some(Box::new(handler));
                    }
                    Err(error) => eprintln!(
                        "ozmad-broker: forced kernel mapping-gated status handler unavailable: {error:?}"
                    ),
                }
                #[cfg(not(all(feature = "kernel-quic-helper", target_os = "linux")))]
                let _ = policy_path;
                eprintln!(
                    "ozmad-broker: forced kernel status selected; userspace fallback is disabled"
                );
            }
            let mut public_http_handler = match read_public_http_origins_config(
                Path::new(PUBLIC_HTTP_ORIGINS_CONFIG),
                unsafe { libc::geteuid() },
            ) {
                Ok(Some(origins)) => {
                    match ozmad::broker_runtime::RuntimePublicHttpPolicy::new(origins) {
                        Ok(policy) => match ozmad::ozmafs_http::PublicHttpBroker::new(
                            policy,
                            Duration::from_secs(10),
                        ) {
                            Ok(handler) => Some(handler),
                            Err(error) => {
                                eprintln!("ozmad-broker: public HTTP provider config rejected: {error:?}");
                                None
                            }
                        },
                        Err(error) => {
                            eprintln!("ozmad-broker: public HTTP origin policy invalid; routes unavailable: {error:?}");
                            None
                        }
                    }
                }
                Ok(None) => None,
                Err(error) => {
                    eprintln!("ozmad-broker: public HTTP provider unavailable; routes remain unavailable: {error}");
                    None
                }
            };
            if let Some(manager) = durable_open_leases.as_ref() {
                if let Err(error) = sessions.attach_durable_open_leases(Arc::clone(manager)) {
                    eprintln!("ozmad-broker: could not attach durable open-lease revocation hook: {error:?}");
                    sessions.disable();
                }
            }
            #[cfg(feature = "sqlite-provider")]
            if let Some(manager) = sqlite_open_leases.as_ref() {
                if let Err(error) = sessions.attach_sqlite_open_leases(Arc::clone(manager)) {
                    eprintln!("ozmad-broker: could not attach SQLite open-lease revocation hook: {error:?}");
                    sessions.disable();
                }
            }
            if let Some(cache) = residency_cache.as_ref() {
                if let Err(error) = sessions.attach_residency_cache(Arc::clone(cache)) {
                    eprintln!("ozmad-broker: could not attach residency-cache revocation hook: {error:?}");
                    sessions.disable();
                }
            }
            if let Some(collaboration) = collaboration_sessions.as_ref() {
                if let Err(error) = sessions.attach_collaboration_sessions(Arc::clone(collaboration)) {
                    eprintln!("ozmad-broker: could not attach FS7 session revocation hook: {error:?}");
                    sessions.disable();
                    collaboration_capabilities_ready = false;
                }
            }
            // Startup loads a root-only catalog only after the broker's
            // settings provider is ready, then activates explicit autostart
            // entries. Any config/recovery/launch failure disables app
            // sessions while leaving the health listener alive.
            let mut app_host = match ozmad::runtime_app_host::RuntimeAppHost::<
                ozmad::runtime_app_host::CatalogLaunchPolicy,
            >::load_system_with_provider_capabilities_and_services_deferred_and_mapping(
                sessions.clone(),
                ozmad::runtime_app_host::ProviderCapabilities {
                    workload: native_backend_selected && admission.is_some(),
                    log: log_store.is_some(),
                    collaboration: collaboration_capabilities_ready,
                    generation_management: generation_manager.is_some(),
                    status: status_handler.is_some() || mapped_status_handler.is_some(),
                    public_http: public_http_handler.is_some(),
                    mapping_bootstrap: mapped_status_handler.is_some(),
                },
            )
            {
                Ok(host) => host,
                Err(error) => {
                    eprintln!("ozmad-broker: app host initialization failed; app routes disabled: {error}");
                    sessions.disable();
                    ozmad::runtime_app_host::RuntimeAppHost::<
                        ozmad::runtime_app_host::CatalogLaunchPolicy,
                    >::disabled_with_session_authority(sessions)
                }
            };
            let app_sessions = app_host.session_authority();
            let (broker_ready_tx, broker_ready_rx) = std::sync::mpsc::sync_channel(1);
            let app_host_shutdown = Arc::clone(&listener_thread_shutdown);
            let app_host_status_tx = listener_status_tx.clone();
            let app_host_worker = thread::Builder::new()
                .name("ozmad-app-autostart".into())
                .spawn(move || {
                    if broker_ready_rx.recv().is_err() {
                        let _ = app_host.shutdown(Duration::from_secs(2));
                        return;
                    }
                    let mut input_seats = match ozmad::seat_handoff::InputListener::configured() {
                        Ok(listener) => listener,
                        Err(error) => {
                            eprintln!("ozmad-broker: input handoff disabled: {error}");
                            None
                        }
                    };
                    if let Err(error) = app_host.launch_autostart() {
                        let _ = app_host_status_tx
                            .send(format!("configured app autostart failed: {error}"));
                        return;
                    }
                    let mut next_check = std::time::Instant::now();
                    while !app_host_shutdown.load(std::sync::atomic::Ordering::Acquire) {
                        if let Some(listener) = input_seats.as_mut() {
                            if let Err(error) = listener.tick(&mut app_host) {
                                eprintln!("ozmad-broker: input handoff failed: {error}");
                                break;
                            }
                        }
                        if std::time::Instant::now() >= next_check {
                            if let Err(error) = app_host.reconcile_account_leases(Duration::from_secs(2)) {
                                eprintln!("ozmad-broker: lease cleanup pending: {error}");
                            }
                            next_check = std::time::Instant::now() + Duration::from_millis(250);
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    if let Err(error) = app_host.shutdown(Duration::from_secs(2)) {
                        eprintln!("ozmad-broker: app host shutdown incomplete: {error}");
                    }
                });
            let app_host_worker = match app_host_worker {
                Ok(worker) => worker,
                Err(error) => {
                    app_sessions.disable();
                    listener_thread_shutdown
                        .store(true, std::sync::atomic::Ordering::Release);
                    let _ = listener_status_tx.send(format!(
                        "app autostart readiness worker unavailable: {error}"
                    ));
                    return;
                }
            };
            #[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
            let subscription_worker = subscription.map(|(path, ready)| {
                let shutdown = listener_thread_shutdown.clone();
                let sessions = app_sessions.clone();
                thread::Builder::new().name("ozmad-dashboard".into()).spawn(move || {
                    if let Err(error) = ozmad::dashboard_subscription::listen(path, sessions, ready, &shutdown) {
                        eprintln!("ozmad-broker: dashboard listener unavailable: {error}");
                    }
                })
            });
            let result = ozmad::broker_runtime::run_local_runtime_listener(
                &listener_thread_shutdown,
                ozmad::broker_runtime::RuntimeListenerConfig {
                    generation: listener_generation,
                    desired_workloads,
                    workload_backend: workload_backend_name,
                    state_dir: PathBuf::from(&state_dir_for_listener),
                    owner_uid: unsafe { libc::geteuid() },
                    sessions: app_sessions,
                    settings_instance_continuity,
                },
                ozmad::broker_runtime::RuntimeListenerServices {
                    workloads: &mut workload_store,
                    settings: &mut settings,
                    ozmafs: ozmad::broker_runtime::RuntimeOzmaFs {
                    item_store: item_store.as_mut(),
                    #[cfg(feature = "sqlite-provider")]
                    sqlite_item_store: sqlite_item_store.as_mut(),
                    #[cfg(feature = "sqlite-provider")]
                    sqlite_open_leases: sqlite_open_leases.clone(),
                    log_store: log_store.as_mut(),
                    open_leases: durable_open_leases.clone(),
                    residency_cache: residency_cache.clone(),
                    collaboration_sessions: collaboration_sessions.clone(),
                    generation_manager: generation_manager.as_mut(),
                    generation_policy: generation_policy.as_ref().map(|policy| {
                        policy as &dyn ozmad::broker_services::GenerationManagementAccessPolicy<
                            ozmad::broker_runtime::RuntimeContext,
                        >
                    }),
                    mapped_status_handler: mapped_status_handler.as_mut().map(|handler| {
                        handler.as_mut() as &mut dyn ozmad::broker::RequestHandler<
                            ozmad::broker_runtime::RuntimeContext,
                        >
                    }),
                    status_handler: status_handler.as_mut().map(|handler| {
                        handler.as_mut() as &mut dyn ozmad::broker::RequestHandler<
                            ozmad::broker_runtime::RuntimeContext,
                        >
                    }),
                    http_items_handler: public_http_handler.as_mut().map(|handler| {
                        handler as &mut dyn ozmad::broker::RequestHandler<
                            ozmad::broker_runtime::RuntimeContext,
                        >
                    }),
                },
                    admission: admission.as_mut(),
                    backend: if native_backend_selected {
                        Some(&mut *workload_backend)
                    } else {
                        None
                    },
                    storage_scope_resolver: storage_scope_resolver.as_ref().map(|resolver| {
                        resolver as &dyn ozmad::admitted_workload::WorkloadStorageScopeResolver
                    }),
                    ready_tx: broker_ready_tx,
                    mesh_workloads: None,
                    mesh_membership_authority,
                    o1_revocation_updates,
                    o1_revocation_update_sender,
                },
            );
            if let Err(error) = result {
                listener_thread_shutdown.store(true, std::sync::atomic::Ordering::Release);
                let _ = listener_status_tx.send(error.to_string());
            }
            #[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
            if let Some(worker) = subscription_worker {
                if worker.map_or(true, |worker| worker.join().is_err()) {
                    eprintln!("ozmad-broker: dashboard worker failed");
                }
            }
            if app_host_worker.join().is_err() {
                let _ = listener_status_tx.send("app autostart worker panicked".into());
            }
        });
    if let Err(error) = listener_spawn {
        eprintln!("ozmad-broker: health listener thread unavailable: {error}");
    }

    let mut listener_unavailable = false;
    loop {
        thread::sleep(Duration::from_secs(1));
        if listener_unavailable {
            continue;
        }
        match listener_status_rx.try_recv() {
            Ok(error) => {
                listener_shutdown.store(true, std::sync::atomic::Ordering::Release);
                eprintln!("ozmad-broker: local listener unavailable: {error}");
                listener_unavailable = true;
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                listener_shutdown.store(true, std::sync::atomic::Ordering::Release);
                eprintln!("ozmad-broker: local listener exited unexpectedly");
                listener_unavailable = true;
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
        }
    }
}

fn verify_generation_intent(
    intent_path: impl AsRef<Path>,
    algorithm: &str,
    public_key_hex: &str,
) -> io::Result<generation::ValidationReport> {
    use generation::{GenerationEnvelope, GenerationTrustKey};

    select_core_generation_algorithm(Some(algorithm))?;
    let key = decode_hex_bytes(public_key_hex, generation::ML_DSA_65_PUBLIC_KEY_BYTES)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let intent = generation::PqcGenerationIntent::read_from_path(intent_path)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let envelope: GenerationEnvelope = intent.into();
    let trust_key = GenerationTrustKey::MlDsa65(key)
        .verify(&envelope)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    Ok(trust_key)
}

fn select_core_generation_algorithm(selector: Option<&str>) -> io::Result<&'static str> {
    match selector {
        Some("ml-dsa-65-v1") => Ok("ml-dsa-65-v1"),
        None => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "OZMA_CORE_GENERATION_ALGORITHM is required; select ml-dsa-65-v1",
        )),
        Some("ed25519-v1") => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ed25519-v1 is not supported for core generation intents",
        )),
        Some(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsupported generation signature algorithm; select ml-dsa-65-v1",
        )),
    }
}

fn decode_hex_bytes(value: &str, expected_bytes: usize) -> Result<Vec<u8>, &'static str> {
    if value.len() != expected_bytes * 2 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("generation public key has invalid hex length or encoding");
    }
    (0..expected_bytes)
        .map(|index| {
            u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
                .map_err(|_| "generation public key has invalid hex length or encoding")
        })
        .collect()
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct DurableState {
    supervisor_generation: u64,
    workloads: Vec<WorkloadRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WorkloadRecord {
    id: String,
    desired: String,
}

fn load_state(path: &str) -> io::Result<DurableState> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(DurableState::default()),
        Err(error) => Err(error),
    }
}

fn store_state(path: &str, state: &DurableState) -> io::Result<()> {
    let parent = std::path::Path::new(path)
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "state path has no parent"))?;
    std::fs::create_dir_all(parent)?;
    let bytes = serde_json::to_vec(state)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let temporary = parent.join(format!(".supervisor-state-{}.tmp", unsafe {
        libc::getpid()
    }));
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    std::fs::rename(&temporary, path)?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn mount_early_filesystems() -> io::Result<()> {
    for (source, target, fs, flags) in [
        (
            "proc",
            "/proc",
            "proc",
            libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
        ),
        (
            "sysfs",
            "/sys",
            "sysfs",
            libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
        ),
        ("devtmpfs", "/dev", "devtmpfs", libc::MS_NOSUID),
    ] {
        std::fs::create_dir_all(target)?;
        let source = CString::new(source).unwrap();
        let target = CString::new(target).unwrap();
        let fs = CString::new(fs).unwrap();
        let result = unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                fs.as_ptr(),
                flags as libc::c_ulong,
                std::ptr::null(),
            )
        };
        if result != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EBUSY) {
                return Err(error);
            }
        }
    }
    Ok(())
}

fn ensure_cgroup_root() -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;

    let root = std::path::Path::new("/sys/fs/cgroup");
    std::fs::create_dir_all(root)?;
    let path = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in cgroup path"))?;
    const CGROUP2_SUPER_MAGIC: libc::c_long = 0x6367_7270;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: path and stat point to valid NUL-terminated/input and writable storage.
    if unsafe { libc::statfs(path.as_ptr(), &mut stat) } != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ENOTSUP) && error.raw_os_error() != Some(libc::EINVAL)
        {
            return Err(error);
        }
    }
    if stat.f_type as libc::c_long != CGROUP2_SUPER_MAGIC {
        let source = CString::new("cgroup2").unwrap();
        let fs_type = CString::new("cgroup2").unwrap();
        // SAFETY: all C strings are NUL-terminated and mount accepts a null data pointer.
        let mounted = unsafe {
            libc::mount(
                source.as_ptr(),
                path.as_ptr(),
                fs_type.as_ptr(),
                (libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC) as libc::c_ulong,
                std::ptr::null(),
            )
        };
        if mounted != 0 {
            return Err(io::Error::last_os_error());
        }
        // Verify the mount actually exposes the v2 control interface.
        if !root.join("cgroup.controllers").is_file()
            || !root.join("cgroup.procs").is_file()
            || !root.join("cgroup.subtree_control").is_file()
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "mounted cgroup filesystem lacks v2 control files",
            ));
        }
    }
    Ok(())
}

fn poweroff_recovery() -> ! {
    // A real image wires this hook to its signed recovery selector. Do not
    // silently reboot into an unverified generation in this reference build.
    eprintln!("ozmad-init: recovery hook unavailable; halting");
    unsafe {
        libc::sync();
        libc::reboot(libc::RB_POWER_OFF);
    }
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}

#[allow(dead_code)]
#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
    use sha2::Digest;

    fn unique_test_dir(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("ozmad-test-{}-{name}", unsafe { libc::getpid() }));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn startup_generation_verifier_accepts_only_selected_mldsa_profile() {
        let dir = unique_test_dir("pqc-generation-intent");
        let artifact = dir.join("kernel.bin");
        let descriptor = dir.join("generation.json");
        let artifact_bytes = b"provisional kernel artifact";
        std::fs::write(&artifact, artifact_bytes).unwrap();

        let seed = [0x71; 32];
        let mut intent = generation::PqcGenerationIntent {
            version: 2,
            signature_algorithm: "ml-dsa-65-v1".into(),
            signer_key_id: String::new(),
            generation_id: "boot-pqc-1".into(),
            rollback_index: 1,
            artifact_path: artifact.display().to_string(),
            artifact_sha256: format!("{:x}", sha2::Sha256::digest(artifact_bytes)),
            signature_hex: String::new(),
        };
        let public_key = intent.sign_with_seed(&seed).unwrap();
        intent.write_to_path(&descriptor).unwrap();
        let public_key_hex: String = public_key
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();

        assert!(
            verify_generation_intent(&descriptor, "ml-dsa-65-v1", &public_key_hex)
                .unwrap()
                .valid
        );
        assert_eq!(
            verify_generation_intent(&descriptor, "unknown", &public_key_hex)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            verify_generation_intent(&descriptor, "ed25519-v1", &public_key_hex)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );

        let wrong_key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[0x72; 32]).unwrap();
        let wrong_key_hex: String = wrong_key
            .public_key()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(
            verify_generation_intent(&descriptor, "ml-dsa-65-v1", &wrong_key_hex)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            verify_generation_intent(&descriptor, "ml-dsa-65-v1", "00")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn startup_generation_selector_requires_explicit_mldsa_profile() {
        assert_eq!(
            select_core_generation_algorithm(None).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            select_core_generation_algorithm(Some("ed25519-v1"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            select_core_generation_algorithm(Some("ml-dsa-65-v1")).unwrap(),
            "ml-dsa-65-v1"
        );
    }

    #[test]
    fn pid1_waits_for_its_child_and_survives_restarts() {
        // A quickly exiting child must not be accidentally reaped as an
        // orphan, and each child generation must be accounted for once.
        let parent = unsafe { libc::getpid() };
        for expected in 0..3 {
            let child = unsafe { libc::fork() };
            assert!(child >= 0);
            if child == 0 {
                unsafe { libc::_exit(expected) }
            }
            let status = wait_for_child(child).unwrap();
            assert!(libc::WIFEXITED(status));
            assert_eq!(libc::WEXITSTATUS(status), expected);
            assert_eq!(unsafe { libc::getpid() }, parent);
        }
        assert_eq!(restart_backoff(0), Duration::from_millis(250));
        assert_eq!(restart_backoff(5), Duration::from_millis(8_000));
    }

    #[test]
    fn repeated_reconciles_increment_generation_once_and_preserve_workloads() {
        let dir = unique_test_dir("reconcile-generations");
        let path = dir.join("state.json");
        let mut state = DurableState {
            supervisor_generation: 0,
            workloads: vec![WorkloadRecord {
                id: "fixture-workload".into(),
                desired: "running".into(),
            }],
        };

        for expected_generation in 1..=3 {
            state.supervisor_generation += 1;
            store_state(path.to_str().unwrap(), &state).unwrap();
            state = load_state(path.to_str().unwrap()).unwrap();
            assert_eq!(state.supervisor_generation, expected_generation);
            assert_eq!(state.workloads.len(), 1);
            assert_eq!(state.workloads[0].id, "fixture-workload");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn durable_state_survives_supervisor_generation_change() {
        let dir = unique_test_dir("state");
        let path = dir.join("state.json");
        let first = DurableState {
            supervisor_generation: 1,
            workloads: vec![WorkloadRecord {
                id: "fixture-workload".into(),
                desired: "running".into(),
            }],
        };
        store_state(path.to_str().unwrap(), &first).unwrap();

        let mut restarted = load_state(path.to_str().unwrap()).unwrap();
        restarted.supervisor_generation += 1;
        store_state(path.to_str().unwrap(), &restarted).unwrap();
        let reconciled = load_state(path.to_str().unwrap()).unwrap();
        assert_eq!(reconciled.supervisor_generation, 2);
        assert_eq!(reconciled.workloads.len(), 1);
        assert_eq!(reconciled.workloads[0].id, "fixture-workload");
        assert_eq!(reconciled.workloads[0].desired, "running");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn corrupt_state_fails_closed_instead_of_resetting_generation() {
        let dir = unique_test_dir("corrupt");
        let path = dir.join("state.json");
        std::fs::write(&path, b"{invalid").unwrap();
        assert_eq!(
            load_state(path.to_str().unwrap()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn write_backend_config(dir: &std::path::Path, contents: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("workload-backend.json");
        std::fs::write(&path, contents).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    fn write_qemu_vm_backend_config(dir: &std::path::Path, contents: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("qemu-vm-backend.json");
        std::fs::write(&path, contents).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    fn write_log_store_config(dir: &std::path::Path, contents: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("log-store.json");
        std::fs::write(&path, contents).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    fn write_ozmafs_provider_config(dir: &std::path::Path, contents: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("ozmafs-provider.json");
        std::fs::write(&path, contents).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    #[test]
    fn ozmafs_provider_config_is_root_scoped_opt_in_and_fails_closed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = unique_test_dir("ozmafs-provider-config");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let owner = unsafe { libc::geteuid() };
        let state_dir = dir.join("state");
        std::fs::create_dir(&state_dir).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let missing = dir.join("missing.json");
        assert!(matches!(
            load_configured_item_store(&missing, &state_dir, owner).unwrap(),
            ConfiguredItemStore::Local(_)
        ));
        assert!(state_dir.join("ozmafs-items-v1").is_dir());
        assert!(!state_dir.join("ozmafs-sqlite-v1").exists());

        let sqlite = write_ozmafs_provider_config(&dir, r#"{"format":1,"provider":"sqlite"}"#);
        #[cfg(feature = "sqlite-provider")]
        {
            let store = load_configured_item_store(&sqlite, &state_dir, owner).unwrap();
            assert!(matches!(store, ConfiguredItemStore::Sqlite(_)));
            assert!(state_dir.join("ozmafs-sqlite-v1/items.sqlite").is_file());
        }
        #[cfg(not(feature = "sqlite-provider"))]
        {
            assert_eq!(
                load_configured_item_store(&sqlite, &state_dir, owner)
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::Unsupported
            );
            assert!(!state_dir.join("ozmafs-sqlite-v1").exists());
        }

        assert_eq!(
            read_ozmafs_provider_config(&sqlite, owner.wrapping_add(1))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        let malformed = write_ozmafs_provider_config(&dir, r#"{"format":1,"provider":"unknown"}"#);
        assert_eq!(
            load_configured_item_store(&malformed, &state_dir, owner)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let writable = write_ozmafs_provider_config(&dir, r#"{"format":1,"provider":"local"}"#);
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            read_ozmafs_provider_config(&writable, owner)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn write_public_http_origins_config(
        dir: &std::path::Path,
        contents: &str,
    ) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("public-http-origins.json");
        std::fs::write(&path, contents).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    fn write_status_profile_config(dir: &std::path::Path, contents: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("status-profile.json");
        std::fs::write(&path, contents).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    #[test]
    fn status_provider_config_is_opt_in_bounded_and_root_scoped() {
        use std::os::unix::fs::PermissionsExt;
        let dir = unique_test_dir("status-profile-config");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let owner = unsafe { libc::geteuid() };
        let missing = dir.join("missing.json");
        assert!(load_configured_status_provider(&missing, owner)
            .unwrap()
            .is_none());

        let disabled = write_status_profile_config(
            &dir,
            r#"{"format":1,"enabled":false,"profile":"org.ozma.indicators/1","generation":4,"sequence":9,"captured_at_ms":1000,"flags_v1":[5],"max_age_ms":300000}"#,
        );
        assert!(load_configured_status_provider(&disabled, owner)
            .unwrap()
            .is_none());

        let enabled = write_status_profile_config(
            &dir,
            r#"{"format":1,"enabled":true,"profile":"org.ozma.indicators/1","generation":4,"sequence":9,"captured_at_ms":1000,"flags_v1":[5],"max_age_ms":300000}"#,
        );
        let (snapshot, max_age) = load_configured_status_provider(&enabled, owner)
            .unwrap()
            .unwrap();
        assert_eq!(snapshot.profile, "org.ozma.indicators/1");
        assert_eq!((snapshot.generation, snapshot.sequence), (4, 9));
        assert_eq!(snapshot.flags_v1, vec![5]);
        assert_eq!(max_age, 300_000);
        assert!(read_status_profile_config(&enabled, owner.wrapping_add(1)).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn status_provider_config_rejects_reserved_flags_and_unknown_fields() {
        use std::os::unix::fs::PermissionsExt;
        let dir = unique_test_dir("status-profile-invalid-config");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let owner = unsafe { libc::geteuid() };
        let invalid_flags = write_status_profile_config(
            &dir,
            r#"{"format":1,"enabled":true,"profile":"org.ozma.indicators/1","generation":4,"sequence":9,"captured_at_ms":1000,"flags_v1":[13],"max_age_ms":300000}"#,
        );
        assert!(read_status_profile_config(&invalid_flags, owner).is_err());
        let unknown = write_status_profile_config(
            &dir,
            r#"{"format":1,"enabled":true,"profile":"org.ozma.indicators/1","generation":4,"sequence":9,"captured_at_ms":1000,"flags_v1":[5],"max_age_ms":300000,"caller":"app"}"#,
        );
        assert!(read_status_profile_config(&unknown, owner).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn write_generation_management_config(
        dir: &std::path::Path,
        contents: &str,
    ) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("generation-management.json");
        std::fs::write(&path, contents).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    #[test]
    fn generation_management_runtime_config_is_opt_in_root_scoped_and_never_resets_lost_state() {
        use std::os::unix::fs::PermissionsExt;
        let dir = unique_test_dir("generation-management-config");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let etc = dir.join("etc");
        std::fs::create_dir(&etc).unwrap();
        std::fs::set_permissions(&etc, std::fs::Permissions::from_mode(0o755)).unwrap();
        let owner = unsafe { libc::geteuid() };
        let owner_name = format!("owner:test-{owner}");
        let app_instance = format!("test.app.instance-{owner}");
        let state_dir = dir.join("var/lib/ozma");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = state_dir.join("generation-management-v1/receipts.json");
        let missing = etc.join("missing.json");
        assert!(
            load_configured_generation_management(&missing, &state, owner)
                .unwrap()
                .is_none()
        );
        assert!(!state.exists());

        let config = |enabled: bool| {
            format!(
                r#"{{"format":1,"enabled":{enabled},"owner":"{owner_name}","app_instance":"{app_instance}","initial_generation":4,"plan_revision":"plan-1","disposition":"cutover"}}"#
            )
        };
        let disabled = write_generation_management_config(&etc, &config(false));
        assert!(
            load_configured_generation_management(&disabled, &state, owner)
                .unwrap()
                .is_none()
        );
        assert!(!state.exists());
        assert_eq!(
            read_generation_management_config(&disabled, owner.wrapping_add(1))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        let enabled = write_generation_management_config(&etc, &config(true));
        let (manager, grant) = load_configured_generation_management(&enabled, &state, owner)
            .unwrap()
            .expect("explicit root-owned config enables the local provider");
        assert_eq!(manager.generation(), 4);
        assert_eq!(manager.selected_plan(), "plan-1");
        assert_eq!(
            grant.disposition,
            ozmad::generation_management::EffectDisposition::Cutover
        );
        assert!(state.is_file());
        drop(manager);
        std::fs::remove_file(&state).unwrap();
        assert!(load_configured_generation_management(&enabled, &state, owner).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn local_log_store_config_is_explicit_strict_and_single_writer() {
        use std::os::unix::fs::PermissionsExt;
        let dir = unique_test_dir("log-store-config");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let owner = unsafe { libc::geteuid() };
        let state = dir.join("state");

        let missing = dir.join("missing.json");
        assert!(load_configured_log_store(&missing, &state, owner)
            .unwrap()
            .is_none());
        assert!(!state.exists());

        let disabled = write_log_store_config(
            &dir,
            r#"{"format":1,"enabled":false,"retention_per_stream":8}"#,
        );
        assert!(load_configured_log_store(&disabled, &state, owner)
            .unwrap()
            .is_none());
        assert!(!state.exists());

        let unknown = write_log_store_config(
            &dir,
            r#"{"format":1,"enabled":true,"retention_per_stream":8,"fallback":true}"#,
        );
        assert_eq!(
            load_configured_log_store(&unknown, &state, owner)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            read_log_store_config(&unknown, owner.wrapping_add(1))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        let writable = write_log_store_config(
            &dir,
            r#"{"format":1,"enabled":true,"retention_per_stream":8}"#,
        );
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            load_configured_log_store(&writable, &state, owner)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o600)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = dir.join("log-store-link.json");
            symlink(&writable, &link).unwrap();
            assert!(read_log_store_config(&link, owner).is_err());
        }

        let invalid_retention = write_log_store_config(
            &dir,
            r#"{"format":1,"enabled":true,"retention_per_stream":257}"#,
        );
        assert_eq!(
            read_log_store_config(&invalid_retention, owner)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        write_log_store_config(
            &dir,
            r#"{"format":1,"enabled":true,"retention_per_stream":8}"#,
        );

        let store = load_configured_log_store(&writable, &state, owner)
            .unwrap()
            .expect("explicit enabled config opens the provider before serving");
        assert!(state.join("writer.lock").is_file());
        assert!(load_configured_log_store(&writable, &state, owner).is_err());
        drop(store);
        let reopened = load_configured_log_store(&writable, &state, owner).unwrap();
        assert!(reopened.is_some());
        drop(reopened);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn public_http_origins_config_is_root_scoped_and_rejects_authority_fields() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = unique_test_dir("public-http-origins-config");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let owner = unsafe { libc::geteuid() };
        assert!(
            read_public_http_origins_config(&dir.join("missing.json"), owner)
                .unwrap()
                .is_none()
        );

        let valid = write_public_http_origins_config(
            &dir,
            r#"{"format":1,"origins":[{"id":"docs","origin":"https://docs.example.test","search_path":"/search"}]}"#,
        );
        let origins = read_public_http_origins_config(&valid, owner)
            .unwrap()
            .unwrap();
        assert_eq!(origins.len(), 1);
        assert_eq!(origins[0].id(), "docs");
        assert!(read_public_http_origins_config(&valid, owner.wrapping_add(1)).is_err());

        let unknown = write_public_http_origins_config(
            &dir,
            r#"{"format":1,"origins":[{"id":"docs","origin":"https://docs.example.test","search_path":"/search","token":"secret"}]}"#,
        );
        assert_eq!(
            read_public_http_origins_config(&unknown, owner)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );

        let duplicate = write_public_http_origins_config(
            &dir,
            r#"{"format":1,"origins":[{"id":"docs","origin":"https://docs.example.test","search_path":null},{"id":"docs","origin":"https://other.example.test","search_path":null}]}"#,
        );
        assert_eq!(
            read_public_http_origins_config(&duplicate, owner)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );

        let credentials = write_public_http_origins_config(
            &dir,
            r#"{"format":1,"origins":[{"id":"docs","origin":"https://user:password@docs.example.test","search_path":null}]}"#,
        );
        assert_eq!(
            read_public_http_origins_config(&credentials, owner)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );

        let writable = write_public_http_origins_config(
            &dir,
            r#"{"format":1,"origins":[{"id":"docs","origin":"https://docs.example.test","search_path":null}]}"#,
        );
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            read_public_http_origins_config(&writable, owner)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.join("public-http-link.json");
        symlink(&writable, &link).unwrap();
        assert!(read_public_http_origins_config(&link, owner).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn workload_backend_config_is_optional_but_strict_when_present() {
        use std::os::unix::fs::PermissionsExt;
        let dir = unique_test_dir("workload-backend-config");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let missing = dir.join("missing.json");
        assert!(
            read_native_backend_config(&missing, unsafe { libc::geteuid() })
                .unwrap()
                .is_none()
        );

        let valid = r#"{"format":1,"enabled":false,"uid_range":{"start":60000,"end":60999},"limits":{"cpu_quota_us":50000,"cpu_period_us":100000,"memory_max_bytes":67108864,"pids_max":8},"artifacts":[{"digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","executable":"/bin/true"}]}"#;
        let path = write_backend_config(&dir, valid);
        let parsed = read_native_backend_config(&path, unsafe { libc::geteuid() })
            .unwrap()
            .unwrap();
        assert!(!parsed.enabled);
        assert_eq!(parsed.artifacts.len(), 1);

        let unknown = write_backend_config(
            &dir,
            &valid.replace("\"enabled\":false", "\"enabled\":false,\"fallback\":true"),
        );
        assert_eq!(
            read_native_backend_config(&unknown, unsafe { libc::geteuid() })
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );

        let invalid_range = write_backend_config(
            &dir,
            &valid.replace("60000", "65530").replace("60999", "65540"),
        );
        assert_eq!(
            read_native_backend_config(&invalid_range, unsafe { libc::geteuid() })
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );

        let writable = write_backend_config(&dir, valid);
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            read_native_backend_config(&writable, unsafe { libc::geteuid() })
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn qemu_vm_backend_config_is_root_scoped_and_strict() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = unique_test_dir("qemu-vm-backend-config");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let owner = unsafe { libc::geteuid() };
        assert!(
            read_qemu_vm_backend_config(&dir.join("missing.json"), owner)
                .unwrap()
                .is_none()
        );

        let valid = r#"{"format":1,"enabled":true,"artifacts":[{"qemu":"/usr/bin/qemu-system-x86_64","kernel":"/var/lib/ozma/vmlinuz","initramfs":"/var/lib/ozma/initramfs.cpio","kernel_cmdline":"console=ttyS0","memory_mib":512,"vcpus":1}]}"#;
        let path = write_qemu_vm_backend_config(&dir, valid);
        let parsed = read_qemu_vm_backend_config(&path, owner).unwrap().unwrap();
        assert!(parsed.enabled);
        assert_eq!(parsed.artifacts.len(), 1);
        assert!(read_qemu_vm_backend_config(&path, owner.wrapping_add(1)).is_err());

        let unknown = write_qemu_vm_backend_config(
            &dir,
            &valid.replace("\"enabled\":true", "\"enabled\":true,\"admit_apps\":true"),
        );
        assert_eq!(
            read_qemu_vm_backend_config(&unknown, owner)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );

        let invalid_limits =
            write_qemu_vm_backend_config(&dir, &valid.replace("\"vcpus\":1", "\"vcpus\":0"));
        assert_eq!(
            read_qemu_vm_backend_config(&invalid_limits, owner)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );

        let writable = write_qemu_vm_backend_config(&dir, valid);
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            read_qemu_vm_backend_config(&writable, owner)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.join("qemu-vm-link.json");
        symlink(&writable, &link).unwrap();
        assert!(read_qemu_vm_backend_config(&link, owner).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn supervisor_qemu_backend_selection_keeps_app_admission_disabled() {
        let qemu =
            select_supervisor_workload_backend(None, Some(Box::new(workload::UnavailableBackend)))
                .unwrap();
        assert_eq!(qemu.1, "qemu_vm_development");
        assert!(!qemu.2);

        let native =
            select_supervisor_workload_backend(Some(Box::new(workload::UnavailableBackend)), None)
                .unwrap();
        assert_eq!(native.1, "native_process_cgroup_v2");
        assert!(native.2);

        assert_eq!(
            select_supervisor_workload_backend(
                Some(Box::new(workload::UnavailableBackend)),
                Some(Box::new(workload::UnavailableBackend)),
            )
            .err()
            .unwrap()
            .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[cfg(unix)]
    #[test]
    fn supervisor_state_directory_walk_rejects_symlinks_before_creation() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = unique_test_dir("state-path-walk");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let real = dir.join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = dir.join("link");
        symlink(&real, &link).unwrap();
        assert_eq!(
            ensure_trusted_state_directory(&link.join("new-state"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(!real.join("new-state").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
