//! Bounded child-QEMU guest lifecycle manager for development hosts.
//!
//! This module owns a directly spawned QEMU child and its QMP lifecycle. It is
//! not selected by the Core Supervisor and does not provide a qualified
//! hypervisor, guest isolation, device leases, or production VM admission.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const JOURNAL_VERSION: u32 = 2;
const QEMU_CPU_MODEL: &str = "max";
const MAX_QMP_LINE: usize = 64 * 1024;
const MAX_CMDLINE: usize = 4096;
static JOURNAL_TEMP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[derive(Debug)]
pub enum GuestError {
    Io(io::Error),
    InvalidConfig(&'static str),
    Journal,
    IdentityMismatch,
    Qmp(String),
    AlreadyExists,
    Timeout(&'static str),
    CommitOutcomeUnknown,
}

impl std::fmt::Display for GuestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "QEMU guest I/O failed: {error}"),
            Self::InvalidConfig(field) => write!(f, "invalid QEMU guest {field}"),
            Self::Journal => write!(f, "QEMU guest journal is invalid"),
            Self::IdentityMismatch => write!(f, "QEMU guest process identity changed"),
            Self::Qmp(error) => write!(f, "QMP operation failed: {error}"),
            Self::AlreadyExists => write!(f, "QEMU guest already has lifecycle state"),
            Self::Timeout(operation) => write!(f, "timed out waiting for QEMU {operation}"),
            Self::CommitOutcomeUnknown => write!(f, "QEMU state changed but journal sync failed"),
        }
    }
}
impl std::error::Error for GuestError {}
impl From<io::Error> for GuestError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

#[derive(Debug, Clone)]
pub struct QemuGuestConfig {
    pub id: String,
    pub qemu: PathBuf,
    pub kernel: PathBuf,
    pub initramfs: PathBuf,
    pub state_root: PathBuf,
    pub kernel_cmdline: String,
    pub memory_mib: u32,
    pub vcpus: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestPhase {
    Running,
    Paused,
    Pausing,
    Resuming,
    Stopping,
    Stopped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProcessIdentity {
    pid: u32,
    start_ticks: u64,
    boot_id: String,
    executable: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GuestRecord {
    version: u32,
    id: String,
    phase: GuestPhase,
    identity: ProcessIdentity,
    qmp_socket: PathBuf,
    kernel_sha256: String,
    initramfs_sha256: String,
    qemu_sha256: String,
    cpu_model: String,
    cmdline_sha256: String,
    memory_mib: u32,
    vcpus: u8,
}

#[derive(Debug, Serialize, Deserialize)]
struct JournalEnvelope {
    journal_version: u32,
    state: GuestRecord,
    sha256: String,
}

/// A directly owned or identity-checked QEMU guest process.
pub struct QemuGuestManager {
    record: GuestRecord,
    child: Option<Child>,
    journal_path: PathBuf,
    _writer_lock: File,
}

impl QemuGuestManager {
    /// Start a generic Linux guest with bounded TCG resources and a private QMP socket.
    pub fn start(config: QemuGuestConfig) -> Result<Self, GuestError> {
        Self::start_profile(config, false)
    }

    /// Run one development fixture to poweroff. Serial bytes are untrusted
    /// diagnostics, never a health appraisal or permission to promote a slot.
    pub fn run_disposable(config: QemuGuestConfig) -> Result<Vec<u8>, GuestError> {
        let deadline = Instant::now() + Duration::from_secs(30);
        Self::start_disposable(config)?.finish_disposable(deadline)
    }

    pub(crate) fn start_disposable(config: QemuGuestConfig) -> Result<Self, GuestError> {
        if unsafe { libc::geteuid() } == 0 {
            return Err(GuestError::InvalidConfig(
                "disposable guest requires non-root host",
            ));
        }
        Self::start_profile(config, true)
    }

    pub(crate) fn finish_disposable(&mut self, deadline: Instant) -> Result<Vec<u8>, GuestError> {
        let log = self.serial_log_path();
        let child = self.child.as_mut().ok_or(GuestError::IdentityMismatch)?;
        let result = reap_disposable(child, &log, deadline);
        self.set_phase(GuestPhase::Stopped)?;
        result
    }

    fn start_profile(config: QemuGuestConfig, disposable: bool) -> Result<Self, GuestError> {
        let paths = validate_config(&config)?;
        let run_dir = paths.state_root.join(&config.id);
        match fs::create_dir(&run_dir) {
            Ok(()) => fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700))?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(GuestError::AlreadyExists)
            }
            Err(error) => return Err(error.into()),
        }
        let writer_lock = acquire_writer_lock(&run_dir.join("manager.lock"), true)?;
        let qmp_socket = run_dir.join("qmp.sock");
        let journal_path = run_dir.join("guest.json");
        let serial_path = run_dir.join("serial.log");
        let stderr_path = run_dir.join("qemu.stderr.log");
        let stderr = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&stderr_path)?;
        let qmp_arg = format!("unix:{},server=on,wait=off", qmp_socket.display());
        let mut command = Command::new(&paths.qemu);
        if disposable {
            if paths
                .state_root
                .as_os_str()
                .as_encoded_bytes()
                .contains(&b',')
            {
                return Err(GuestError::InvalidConfig(
                    "QEMU option delimiter in state path",
                ));
            }
            command.current_dir(&run_dir).args([
                "-nic",
                "none",
                "-sandbox",
                "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
            ]);
        }
        let gpu = paths.state_root.join("trusted-virgl");
        let isolated = paths.state_root.join("isolated-virgl");
        let mut machine = "q35,accel=tcg";
        if disposable && isolated.try_exists()? {
            use std::os::unix::fs::FileTypeExt;
            let socket = paths.state_root.join("gpu.sock");
            if gpu.try_exists()?
                || config.memory_mib != 1024
                || !paths.state_root.join("display.virtio").is_file()
                || !fs::symlink_metadata(&socket)?.file_type().is_socket()
            {
                return Err(GuestError::InvalidConfig(
                    "invalid isolated virgl admission",
                ));
            }
            machine = "q35,accel=tcg,memory-backend=ozram";
            command
                .args([
                    "-object",
                    "memory-backend-memfd,id=ozram,size=1024M,share=on",
                ])
                .arg("-chardev")
                .arg(format!("socket,id=ozgpu,path={}", socket.display()))
                .args(["-device", "vhost-user-gpu-pci,chardev=ozgpu"]);
        }
        if disposable && gpu.try_exists()? {
            use std::os::unix::fs::FileTypeExt;
            let node = fs::read_to_string(gpu)?;
            let suffix = node.strip_prefix("/dev/dri/renderD").unwrap_or("");
            if suffix.is_empty()
                || !suffix.bytes().all(|b| b.is_ascii_digit())
                || config.memory_mib < 1024
                || !paths.state_root.join("display.virtio").is_file()
                || !fs::symlink_metadata(&node)?.file_type().is_char_device()
            {
                return Err(GuestError::InvalidConfig("invalid virgl admission"));
            }
            command
                .arg("-display")
                .arg(format!("egl-headless,rendernode={node}"))
                .args(["-device", "virtio-gpu-gl-pci"]);
        } else {
            command.args(["-display", "none"]);
        }
        command
            .arg("-no-user-config")
            .arg("-nodefaults")
            .arg("-machine")
            .arg(machine)
            .arg("-cpu")
            .arg(QEMU_CPU_MODEL)
            .arg("-m")
            .arg(config.memory_mib.to_string())
            .arg("-smp")
            .arg(config.vcpus.to_string())
            .arg("-monitor")
            .arg("none")
            .arg("-no-reboot")
            .arg("-serial")
            .arg(format!("file:{}", serial_path.display()));
        if disposable {
            // Keep ttyS3 stable even without a writable share on ttyS2.
            let mut ports = Vec::new();
            for name in ["documents.sock", "share.sock", "stop.sock"] {
                let socket = paths.state_root.join(name);
                ports.push(if socket.try_exists()? {
                    format!("unix:{}", socket.display())
                } else {
                    "null".to_string()
                });
            }
            let display = paths.state_root.join("display.sock");
            let clipboard = paths.state_root.join("clipboard.sock");
            let speaker = paths.state_root.join("speaker.sock");
            let stream = paths.state_root.join("audio-stream.sock");
            let input = paths.state_root.join("audio-input.sock");
            let virtio =
                display.try_exists()? && paths.state_root.join("display.virtio").try_exists()?;
            if virtio
                || clipboard.try_exists()?
                || speaker.try_exists()?
                || stream.try_exists()?
                || input.try_exists()?
            {
                command.args(["-device", "virtio-serial-pci,id=ozbus"]);
            }
            if input.try_exists()? {
                command
                    .arg("-chardev")
                    .arg(format!("socket,id=ozinput,path={}", input.display()))
                    .args([
                        "-device",
                        "virtserialport,bus=ozbus.0,nr=5,chardev=ozinput,name=org.ozma.input",
                    ]);
            }
            if stream.try_exists()? {
                command
                    .arg("-chardev")
                    .arg(format!("socket,id=ozstream,path={}", stream.display()))
                    .args([
                        "-device",
                        "virtserialport,bus=ozbus.0,nr=4,chardev=ozstream,name=org.ozma.stream",
                    ]);
            }
            if speaker.try_exists()? {
                command
                    .arg("-chardev")
                    .arg(format!("socket,id=ozspeaker,path={}", speaker.display()))
                    .args([
                        "-device",
                        "virtserialport,bus=ozbus.0,nr=3,chardev=ozspeaker,name=org.ozma.speaker",
                    ]);
            }
            if clipboard.try_exists()? {
                command
                    .arg("-chardev")
                    .arg(format!("socket,id=ozclip,path={}", clipboard.display()))
                    .args([
                        "-device",
                        "virtserialport,bus=ozbus.0,nr=2,chardev=ozclip,name=org.ozma.clipboard",
                    ]);
            }
            if display.try_exists()? {
                // Reserve the four ISA UARTs so the PCI display port is always ttyS4.
                command
                    .arg("-chardev")
                    .arg(format!("socket,id=ozdisplay,path={}", display.display()));
                if virtio {
                    command.args([
                        "-device",
                        "virtserialport,bus=ozbus.0,nr=1,chardev=ozdisplay,name=org.ozma.display",
                    ]);
                } else {
                    command.args(["-device", "pci-serial,chardev=ozdisplay"]);
                }
            } else {
                while ports.last().is_some_and(|port| port == "null") {
                    ports.pop();
                }
            }
            for port in ports {
                command.arg("-serial").arg(port);
            }
        }
        let mut child = command
            .arg("-qmp")
            .arg(qmp_arg)
            .arg("-kernel")
            .arg(&paths.kernel)
            .arg("-initrd")
            .arg(&paths.initramfs)
            .arg("-append")
            .arg(&config.kernel_cmdline)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr))
            .spawn()?;

        let result = (|| {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut connected = None;
            while Instant::now() < deadline {
                if let Some(status) = child.try_wait()? {
                    return Err(GuestError::Qmp(format!(
                        "QEMU exited during startup: {status}"
                    )));
                }
                match Qmp::connect(&qmp_socket) {
                    Ok(qmp) => {
                        connected = Some(qmp);
                        break;
                    }
                    Err(_) => thread::sleep(Duration::from_millis(20)),
                }
            }
            let mut qmp = connected.ok_or(GuestError::Timeout("QMP startup"))?;
            let status = qmp.execute("query-status")?;
            if status.get("status").and_then(Value::as_str) != Some("running") {
                return Err(GuestError::Qmp("guest did not enter running state".into()));
            }
            let identity = process_identity(child.id(), &paths.qemu)?;
            let record = GuestRecord {
                version: JOURNAL_VERSION,
                id: config.id.clone(),
                phase: GuestPhase::Running,
                identity,
                qmp_socket: qmp_socket.clone(),
                kernel_sha256: digest_file(&paths.kernel)?,
                initramfs_sha256: digest_file(&paths.initramfs)?,
                qemu_sha256: digest_file(&paths.qemu)?,
                cpu_model: QEMU_CPU_MODEL.to_owned(),
                cmdline_sha256: digest_bytes(config.kernel_cmdline.as_bytes()),
                memory_mib: config.memory_mib,
                vcpus: config.vcpus,
            };
            persist_record(&journal_path, &record)?;
            Ok((record, qmp))
        })();
        match result {
            Ok((record, _qmp)) => Ok(Self {
                record,
                child: Some(child),
                journal_path,
                _writer_lock: writer_lock,
            }),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                drop(writer_lock);
                let _ = fs::remove_dir_all(run_dir);
                Err(error)
            }
        }
    }

    /// Reopen an existing journal and adopt only the exact still-running QEMU process.
    pub fn reopen(config: QemuGuestConfig) -> Result<Self, GuestError> {
        let paths = validate_config(&config)?;
        let run_dir = paths.state_root.join(&config.id);
        let writer_lock = acquire_writer_lock(&run_dir.join("manager.lock"), false)?;
        let journal_path = run_dir.join("guest.json");
        let record = load_record(&journal_path)?;
        let expected_qmp = run_dir.join("qmp.sock");
        if record.id != config.id
            || record.memory_mib != config.memory_mib
            || record.vcpus != config.vcpus
            || record.cpu_model != QEMU_CPU_MODEL
            || record.kernel_sha256 != digest_file(&paths.kernel)?
            || record.initramfs_sha256 != digest_file(&paths.initramfs)?
            || record.qemu_sha256 != digest_file(&paths.qemu)?
            || record.cmdline_sha256 != digest_bytes(config.kernel_cmdline.as_bytes())
            || record.qmp_socket != expected_qmp
            || record.identity.executable != paths.qemu
        {
            return Err(GuestError::IdentityMismatch);
        }
        let mut record = record;
        if record.phase == GuestPhase::Stopped {
            return Ok(Self {
                record,
                child: None,
                journal_path,
                _writer_lock: writer_lock,
            });
        }
        if !process_matches(&record.identity) {
            if record.phase == GuestPhase::Stopping {
                record.phase = GuestPhase::Stopped;
                persist_record(&journal_path, &record)?;
                return Ok(Self {
                    record,
                    child: None,
                    journal_path,
                    _writer_lock: writer_lock,
                });
            }
            return Err(GuestError::IdentityMismatch);
        }
        let mut qmp = Qmp::connect(&record.qmp_socket)?;
        let observed = qmp.execute("query-status")?;
        let observed_phase = match observed.get("status").and_then(Value::as_str) {
            Some("running") => GuestPhase::Running,
            Some("paused") => GuestPhase::Paused,
            _ => return Err(GuestError::IdentityMismatch),
        };
        if record.phase != observed_phase {
            if !matches!(
                record.phase,
                GuestPhase::Pausing | GuestPhase::Resuming | GuestPhase::Stopping
            ) {
                return Err(GuestError::IdentityMismatch);
            }
            record.phase = observed_phase;
            persist_record(&journal_path, &record)?;
        }
        Ok(Self {
            record,
            child: None,
            journal_path,
            _writer_lock: writer_lock,
        })
    }

    pub fn phase(&self) -> GuestPhase {
        self.record.phase
    }
    pub fn serial_log_path(&self) -> PathBuf {
        self.journal_path.parent().unwrap().join("serial.log")
    }

    pub fn pause(&mut self) -> Result<(), GuestError> {
        if self.record.phase == GuestPhase::Paused {
            return Ok(());
        }
        self.ensure_identity()?;
        self.set_phase(GuestPhase::Pausing)?;
        let mut qmp = Qmp::connect(&self.record.qmp_socket)?;
        qmp.execute("stop")?;
        self.require_status(&mut qmp, "paused")?;
        self.set_phase(GuestPhase::Paused)
    }

    pub fn resume(&mut self) -> Result<(), GuestError> {
        if self.record.phase == GuestPhase::Running {
            return Ok(());
        }
        self.ensure_identity()?;
        self.set_phase(GuestPhase::Resuming)?;
        let mut qmp = Qmp::connect(&self.record.qmp_socket)?;
        qmp.execute("cont")?;
        self.require_status(&mut qmp, "running")?;
        self.set_phase(GuestPhase::Running)
    }

    pub fn stop(&mut self) -> Result<(), GuestError> {
        if self.record.phase == GuestPhase::Stopped {
            return Ok(());
        }
        self.ensure_identity()?;
        self.set_phase(GuestPhase::Stopping)?;
        let mut qmp = Qmp::connect(&self.record.qmp_socket)?;
        qmp.execute("quit")?;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let exited = if let Some(child) = self.child.as_mut() {
                child.try_wait()?.is_some()
            } else {
                !process_matches(&self.record.identity)
            };
            if exited {
                break;
            }
            if Instant::now() >= deadline {
                return Err(GuestError::Timeout("shutdown"));
            }
            thread::sleep(Duration::from_millis(10));
        }
        self.set_phase(GuestPhase::Stopped)
    }

    fn ensure_identity(&self) -> Result<(), GuestError> {
        verify_process(&self.record.identity)
    }
    fn require_status(&self, qmp: &mut Qmp, expected: &str) -> Result<(), GuestError> {
        let observed = qmp.execute("query-status")?;
        if observed.get("status").and_then(Value::as_str) == Some(expected) {
            Ok(())
        } else {
            Err(GuestError::Qmp(format!("expected guest status {expected}")))
        }
    }
    fn set_phase(&mut self, phase: GuestPhase) -> Result<(), GuestError> {
        self.record.phase = phase;
        persist_record(&self.journal_path, &self.record)
            .map_err(|_| GuestError::CommitOutcomeUnknown)
    }
}

fn reap_disposable(
    child: &mut Child,
    log: &Path,
    deadline: Instant,
) -> Result<Vec<u8>, GuestError> {
    let result = wait_disposable(child, log, deadline);
    if result.is_err() {
        // Only the directly owned child may be killed; never signal a journal PID.
        let _ = child.kill();
        child.wait()?;
    }
    result
}

fn wait_disposable(
    child: &mut Child,
    log: &Path,
    deadline: Instant,
) -> Result<Vec<u8>, GuestError> {
    const MAX_SERIAL: u64 = 256 * 1024;
    loop {
        if Instant::now() >= deadline {
            return Err(GuestError::Timeout("disposable guest poweroff"));
        }
        if fs::metadata(log)?.len() > MAX_SERIAL {
            return Err(GuestError::InvalidConfig("guest serial budget exceeded"));
        }
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                return Err(GuestError::Qmp(format!("QEMU exited: {status}")));
            }
            let mut bytes = Vec::new();
            File::open(log)?
                .take(MAX_SERIAL + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_SERIAL {
                return Err(GuestError::InvalidConfig("guest serial budget exceeded"));
            }
            return Ok(bytes);
        }
        thread::sleep(Duration::from_millis(25));
    }
}

struct ValidatedPaths {
    qemu: PathBuf,
    kernel: PathBuf,
    initramfs: PathBuf,
    state_root: PathBuf,
}

fn validate_config(config: &QemuGuestConfig) -> Result<ValidatedPaths, GuestError> {
    if !valid_token(&config.id) {
        return Err(GuestError::InvalidConfig("id"));
    }
    if config.kernel_cmdline.len() > MAX_CMDLINE || config.kernel_cmdline.contains('\0') {
        return Err(GuestError::InvalidConfig("kernel command line"));
    }
    if !(64..=4096).contains(&config.memory_mib) || !(1..=8).contains(&config.vcpus) {
        return Err(GuestError::InvalidConfig("resource bounds"));
    }
    let qemu = regular_executable(&config.qemu)?;
    let kernel = regular_file(&config.kernel)?;
    let initramfs = regular_file(&config.initramfs)?;
    if let Ok(metadata) = fs::symlink_metadata(&config.state_root) {
        if metadata.file_type().is_symlink() {
            return Err(GuestError::InvalidConfig("private state directory"));
        }
    }
    fs::create_dir_all(&config.state_root)?;
    let state_root = fs::canonicalize(&config.state_root)?;
    let metadata = fs::symlink_metadata(&state_root)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(GuestError::InvalidConfig("private state directory"));
    }
    Ok(ValidatedPaths {
        qemu,
        kernel,
        initramfs,
        state_root,
    })
}

fn regular_file(path: &Path) -> Result<PathBuf, GuestError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(GuestError::InvalidConfig("input file"));
    }
    fs::canonicalize(path).map_err(GuestError::Io)
}
fn regular_executable(path: &Path) -> Result<PathBuf, GuestError> {
    let executable = regular_file(path)?;
    let metadata = fs::metadata(&executable)?;
    if metadata.mode() & 0o111 == 0 || metadata.mode() & 0o022 != 0 {
        return Err(GuestError::InvalidConfig("QEMU executable permissions"));
    }
    Ok(executable)
}
fn valid_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn digest_file(path: &Path) -> Result<String, GuestError> {
    Ok(format!("{:x}", Sha256::digest(fs::read(path)?)))
}
fn digest_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn acquire_writer_lock(path: &Path, create: bool) -> Result<File, GuestError> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    if create {
        options.create_new(true).mode(0o600);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(GuestError::InvalidConfig("manager lock"));
    }
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(file)
}

fn process_identity(pid: u32, executable: &Path) -> Result<ProcessIdentity, GuestError> {
    let start_ticks = process_start_ticks(pid)?;
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned();
    let identity = ProcessIdentity {
        pid,
        start_ticks,
        boot_id,
        executable: executable.to_path_buf(),
    };
    verify_process(&identity)?;
    Ok(identity)
}
fn process_start_ticks(pid: u32) -> Result<u64, GuestError> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let fields: Vec<_> = stat[stat.rfind(')').ok_or(GuestError::IdentityMismatch)? + 2..]
        .split_whitespace()
        .collect();
    fields
        .get(19)
        .ok_or(GuestError::IdentityMismatch)?
        .parse()
        .map_err(|_| GuestError::IdentityMismatch)
}
fn process_matches(identity: &ProcessIdentity) -> bool {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_owned())
        == Some(identity.boot_id.clone())
        && process_start_ticks(identity.pid).ok() == Some(identity.start_ticks)
        && !process_is_zombie(identity.pid)
        && fs::read_link(format!("/proc/{}/exe", identity.pid))
            .ok()
            .and_then(|p| fs::canonicalize(p).ok())
            == Some(identity.executable.clone())
}
fn process_is_zombie(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|stat| stat.rfind(')').map(|end| stat[end + 2..].starts_with('Z')))
        .unwrap_or(true)
}
fn verify_process(identity: &ProcessIdentity) -> Result<(), GuestError> {
    if process_matches(identity) {
        Ok(())
    } else {
        Err(GuestError::IdentityMismatch)
    }
}

fn persist_record(path: &Path, state: &GuestRecord) -> Result<(), GuestError> {
    let bytes = serde_json::to_vec(state).map_err(|_| GuestError::Journal)?;
    let envelope = JournalEnvelope {
        journal_version: JOURNAL_VERSION,
        sha256: format!("{:x}", Sha256::digest(&bytes)),
        state: state.clone(),
    };
    let encoded = serde_json::to_vec(&envelope).map_err(|_| GuestError::Journal)?;
    let parent = path.parent().ok_or(GuestError::Journal)?;
    let sequence = JOURNAL_TEMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let temp = parent.join(format!(".guest-{}-{sequence}.tmp", std::process::id()));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&temp)?;
        file.write_all(&encoded)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)?;
        File::open(parent)?
            .sync_all()
            .map_err(|_| GuestError::CommitOutcomeUnknown)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}
fn load_record(path: &Path) -> Result<GuestRecord, GuestError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(GuestError::Journal);
    }
    if metadata.len() > 64 * 1024 {
        return Err(GuestError::Journal);
    }
    let envelope: JournalEnvelope =
        serde_json::from_slice(&fs::read(path)?).map_err(|_| GuestError::Journal)?;
    let bytes = serde_json::to_vec(&envelope.state).map_err(|_| GuestError::Journal)?;
    if envelope.journal_version != JOURNAL_VERSION
        || envelope.state.version != JOURNAL_VERSION
        || format!("{:x}", Sha256::digest(bytes)) != envelope.sha256
    {
        return Err(GuestError::Journal);
    }
    Ok(envelope.state)
}

struct Qmp {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
    next_id: u64,
}
impl Qmp {
    fn connect(path: &Path) -> Result<Self, GuestError> {
        let stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        let writer = stream.try_clone()?;
        let mut qmp = Self {
            reader: BufReader::new(stream),
            writer,
            next_id: 0,
        };
        let greeting = qmp.read_json()?;
        if !greeting.get("QMP").is_some_and(Value::is_object) {
            return Err(GuestError::Qmp("missing QMP greeting".into()));
        }
        qmp.execute("qmp_capabilities")?;
        Ok(qmp)
    }
    fn execute(&mut self, command: &str) -> Result<Value, GuestError> {
        self.next_id += 1;
        let id = self.next_id;
        let bytes = serde_json::to_vec(&json!({"execute": command, "id": id}))
            .map_err(|e| GuestError::Qmp(e.to_string()))?;
        self.writer.write_all(&bytes)?;
        self.writer.write_all(b"\r\n")?;
        loop {
            let value = self.read_json()?;
            if value.get("event").is_some() {
                continue;
            }
            if value.get("id").and_then(Value::as_u64) != Some(id) {
                return Err(GuestError::Qmp("response ID mismatch".into()));
            }
            if let Some(error) = value.get("error") {
                return Err(GuestError::Qmp(error.to_string()));
            }
            return value
                .get("return")
                .cloned()
                .ok_or_else(|| GuestError::Qmp("response lacks return".into()));
        }
    }
    fn read_json(&mut self) -> Result<Value, GuestError> {
        let mut line = String::new();
        let bytes = self.reader.read_line(&mut line)?;
        if bytes == 0 || bytes > MAX_QMP_LINE {
            return Err(GuestError::Qmp("empty or oversized QMP record".into()));
        }
        serde_json::from_str(&line).map_err(|e| GuestError::Qmp(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn disposable_deadline_and_log_overflow_reap_owned_process() {
        let path = std::env::temp_dir().join(format!("ozma-serial-{}", std::process::id()));
        let file = File::create_new(&path).unwrap();
        let mut child = Command::new("sleep").arg("60").spawn().unwrap();
        assert!(matches!(
            reap_disposable(&mut child, &path, Instant::now()),
            Err(GuestError::Timeout(_))
        ));
        assert!(child.try_wait().unwrap().is_some());
        file.set_len(256 * 1024 + 1).unwrap();
        let mut child = Command::new("sleep").arg("60").spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        assert!(matches!(
            reap_disposable(&mut child, &path, deadline),
            Err(GuestError::InvalidConfig("guest serial budget exceeded"))
        ));
        assert!(child.try_wait().unwrap().is_some());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn qmp_handshake_events_and_response_ids_are_checked() {
        let dir = std::env::temp_dir().join(format!("ozma-qmp-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let path = dir.join("qmp.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(b"{\"QMP\":{}}\r\n").unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut command = String::new();
            reader.read_line(&mut command).unwrap();
            assert!(command.contains("qmp_capabilities"));
            stream
                .write_all(b"{\"event\":\"RESET\"}\r\n{\"return\":{},\"id\":1}\r\n")
                .unwrap();
            command.clear();
            reader.read_line(&mut command).unwrap();
            assert!(command.contains("query-status"));
            stream
                .write_all(b"{\"return\":{\"status\":\"running\"},\"id\":2}\r\n")
                .unwrap();
        });
        let mut qmp = Qmp::connect(&path).unwrap();
        assert_eq!(
            qmp.execute("query-status").unwrap(),
            json!({"status":"running"})
        );
        server.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn journal_detects_modified_state() {
        let dir = std::env::temp_dir().join(format!("ozma-guest-journal-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("guest.json");
        let record = GuestRecord {
            version: JOURNAL_VERSION,
            id: "test".into(),
            phase: GuestPhase::Paused,
            identity: ProcessIdentity {
                pid: std::process::id(),
                start_ticks: 1,
                boot_id: "boot".into(),
                executable: PathBuf::from("/bin/true"),
            },
            qmp_socket: dir.join("qmp.sock"),
            kernel_sha256: "a".repeat(64),
            initramfs_sha256: "b".repeat(64),
            qemu_sha256: "c".repeat(64),
            cpu_model: QEMU_CPU_MODEL.into(),
            cmdline_sha256: "d".repeat(64),
            memory_mib: 64,
            vcpus: 1,
        };
        persist_record(&path, &record).unwrap();
        assert_eq!(load_record(&path).unwrap().id, "test");
        let mut envelope: JournalEnvelope =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        envelope.state.id.push('x');
        fs::write(&path, serde_json::to_vec(&envelope).unwrap()).unwrap();
        assert!(matches!(load_record(&path), Err(GuestError::Journal)));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn writer_lock_excludes_a_second_manager_instance() {
        let dir = std::env::temp_dir().join(format!("ozma-manager-lock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("manager.lock");
        let first = acquire_writer_lock(&path, true).unwrap();
        assert!(matches!(
            acquire_writer_lock(&path, false),
            Err(GuestError::Io(error)) if error.kind() == io::ErrorKind::WouldBlock
        ));
        drop(first);
        let second = acquire_writer_lock(&path, false).unwrap();
        drop(second);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn config_bounds_resources_and_rejects_shell_control() {
        assert!(!valid_token("../../qmp"));
        assert!(valid_token("guest-1"));
        let mut config = QemuGuestConfig {
            id: "vm".into(),
            qemu: "/qemu".into(),
            kernel: "/kernel".into(),
            initramfs: "/initrd".into(),
            state_root: "/state".into(),
            kernel_cmdline: "console=ttyS0".into(),
            memory_mib: 63,
            vcpus: 1,
        };
        assert!(matches!(
            validate_config(&config),
            Err(GuestError::InvalidConfig("resource bounds"))
        ));
        config.memory_mib = 64;
        config.kernel_cmdline = "a\0b".into();
        assert!(matches!(
            validate_config(&config),
            Err(GuestError::InvalidConfig("kernel command line"))
        ));
    }
}
