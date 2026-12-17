//! Guest probe for cgroup v2 bootstrap, pre-exec placement and privilege drop.
//! Development-only: exercises one provisional QEMU kernel, not a sandbox SKU.
#[cfg(not(feature = "qemu-smoke"))]
compile_error!("cgroup-v2-qemu-smoke requires the qemu-smoke feature");

use ozmad::app_session::AppSessionContext;
use ozmad::broker::{
    BrokerFault, BrokerRequest, Operation, PeerCredentials, RequestAuthorizer, StrictJson,
};
use ozmad::cgroup_v2::{bootstrap_pid1, CgroupManager, Limits};
use ozmad::native_process::{ArtifactRegistry, NativeProcessBackend, RegisteredArtifact};
use ozmad::trusted_launcher::{
    AppLaunchPolicy, LaunchAuthorization, TrustedAppLauncher, TrustedAppSpec,
};
use ozmad::workload::{
    BackendKind, DesiredPhase, ObservedPhase, WorkloadBackend, WorkloadDesired, WorkloadId,
    WorkloadRequirements,
};
use sha2::Digest;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

const TEST_UID: u32 = 65_534;
const TEST_GID: u32 = 65_534;

fn main() {
    let mode = env::args().nth(1);
    let result = match mode.as_deref() {
        Some("--workload") => run_workload(),
        Some("--p2-worker") => {
            if let Some(directory) = env::args().nth(2) {
                let _ = fs::write(Path::new(&directory).join("worker-main"), "main");
            }
            ozmad::capability_p2_cgroup_qemu::worker_entrypoint()
        }
        Some("--native-probe-worker") => run_native_probe_worker(),
        Some("--launcher-stop-worker") => run_trusted_launcher_worker(Duration::from_secs(10)),
        Some("--launcher-natural-worker") => {
            run_trusted_launcher_worker(Duration::from_millis(250))
        }
        _ => run_init(),
    };
    if let Err(error) = result {
        eprintln!("cgroup-v2-smoke-error={error}");
        if mode.is_none() {
            poweroff_guest();
        }
        std::process::exit(1);
    }
    if mode.is_none() {
        poweroff_guest();
    }
}

fn run_init() -> io::Result<()> {
    if unsafe { libc::getpid() } != 1 || unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "probe must start as root PID1",
        ));
    }
    mount(
        "proc",
        "/proc",
        "proc",
        libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
    )?;
    mount(
        "sysfs",
        "/sys",
        "sysfs",
        libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
    )?;
    mount("devtmpfs", "/dev", "devtmpfs", libc::MS_NOSUID)?;
    fs::create_dir_all("/sys/fs/cgroup")?;
    mount(
        "none",
        "/sys/fs/cgroup",
        "cgroup2",
        libc::MS_NOSUID | libc::MS_NODEV,
    )?;

    let workload_root = bootstrap_pid1("/sys/fs/cgroup", "ozma-system", "ozma-workloads")?;
    println!("cgroup-v2-root=mounted controllers-enabled=cpu,memory,pids");
    let manager = CgroupManager::open_delegated(&workload_root, unsafe { libc::geteuid() })?;
    let cgroup = manager.create(
        "probe-1",
        Limits {
            cpu_quota_us: 50_000,
            cpu_period_us: 100_000,
            memory_max_bytes: 64 * 1024 * 1024,
            pids_max: 2,
        },
    )?;
    assert_control(cgroup.path().join("cpu.max"), "50000 100000")?;
    assert_control(cgroup.path().join("memory.max"), "67108864")?;
    assert_control(cgroup.path().join("pids.max"), "2")?;
    if !cgroup.path().join("cgroup.kill").exists() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroup.kill unavailable",
        ));
    }
    println!("cgroup-v2-limits=cpu,memory,pids applied cgroup.kill=available");

    let marker = PathBuf::from("/tmp/workload-report");
    let _ = fs::remove_file(&marker);
    let mut command = Command::new(env::current_exe()?);
    command
        .arg("--workload")
        .arg(cgroup.path())
        .arg(&workload_root)
        .arg(&marker)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());

    let cap_last = fs::read_to_string("/proc/sys/kernel/cap_last_cap")?
        .trim()
        .parse::<u32>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid cap_last_cap"))?;
    let barrier = ozmad::cgroup_v2::ChildStartBarrier::new()?;
    let mut pid_fds = [-1; 2];
    if unsafe { libc::pipe2(pid_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let pid_read_fd = pid_fds[0];
    let pid_write_fd = pid_fds[1];
    // SAFETY: the read descriptor is owned by this File and the child closes
    // its forked copy in the first pre-exec hook.
    let mut pid_reader = unsafe { fs::File::from_raw_fd(pid_read_fd) };
    unsafe {
        command.pre_exec(move || report_child_pid(pid_read_fd, pid_write_fd));
    }
    barrier.install(&mut command);
    // This pre-exec hook runs after the placement barrier is released. Until
    // then the trusted helper is blocked and cannot execute workload code.
    unsafe {
        command.pre_exec(move || drop_privileges(TEST_UID, TEST_GID, cap_last));
    }
    let spawn_thread = thread::spawn(move || {
        let result = command.spawn();
        if result.is_err() {
            // This closes the parent copy on spawn failure so the PID reader
            // sees EOF instead of hanging forever.
            unsafe { libc::close(pid_write_fd) };
        }
        result
    });
    let mut pid_bytes = [0u8; 4];
    if let Err(error) = pid_reader.read_exact(&mut pid_bytes) {
        let spawn_error = match spawn_thread.join() {
            Ok(Err(spawn_error)) => spawn_error.to_string(),
            Ok(Ok(_child)) => "spawn unexpectedly completed before PID handoff".to_owned(),
            Err(_) => "spawn thread panicked".to_owned(),
        };
        return Err(io::Error::other(format!(
            "PID handoff failed: {error}; spawn result: {spawn_error}"
        )));
    }
    let child_pid = u32::from_ne_bytes(pid_bytes);
    // SAFETY: the child wrote the complete PID before blocking at the barrier;
    // the parent's write end is no longer needed.
    unsafe { libc::close(pid_write_fd as RawFd) };
    if marker.exists() {
        return Err(io::Error::other(
            "workload executed before cgroup placement",
        ));
    }
    cgroup.place_pid_and_release(child_pid, barrier)?;
    let mut child = spawn_thread
        .join()
        .map_err(|_| io::Error::other("spawn thread panicked"))??;
    if child.id() != child_pid {
        return Err(io::Error::other("pre-exec PID handoff mismatch"));
    }
    let report = wait_for_file(&marker, Duration::from_secs(5))?;
    verify_workload_report(&report, cgroup.path())?;
    println!("cgroup-v2-pre-exec-placement=passed");
    println!("cgroup-v2-privilege-drop=uid:{TEST_UID},gid:{TEST_GID},nnp:1,caps:0");
    println!("cgroup-v2-escape=denied");
    println!("cgroup-v2-pids-limit=denied-extra-fork");

    let descendant = report
        .lines()
        .find_map(|line| line.strip_prefix("descendant_pid="))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing descendant PID"))?
        .parse::<libc::pid_t>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid descendant PID"))?;
    let reaper = thread::spawn(move || reap_specific_child(descendant));
    let status = cgroup.kill_and_reap(&mut child)?;
    if !status.success() {
        // SIGKILL is expected; `Child::wait` reports the signal as non-success.
        if status.signal() != Some(libc::SIGKILL) {
            return Err(io::Error::other(format!(
                "unexpected child status: {status}"
            )));
        }
    }
    reaper
        .join()
        .map_err(|_| io::Error::other("descendant reaper panicked"))??;
    let events = fs::read_to_string(cgroup.path().join("cgroup.events"))?;
    if !events.lines().any(|line| line.trim() == "populated 0") {
        return Err(io::Error::other("cgroup remains populated after kill"));
    }
    println!("cgroup-v2-descendant-cleanup=populated-0");
    run_native_backend_probe(&workload_root)?;
    run_trusted_launcher_probe(&workload_root)?;
    let p2_enabled = fs::read_to_string("/proc/cmdline")?
        .split_whitespace()
        .any(|argument| argument == "ozma.p2=1");
    if p2_enabled {
        ozmad::capability_p2_cgroup_qemu::run(&workload_root, &env::current_exe()?)?;
    }
    println!("cgroup-v2-smoke-result=passed qualification=none");
    Ok(())
}

fn run_trusted_launcher_worker(lifetime: Duration) -> io::Result<()> {
    let report_path = env::args_os()
        .nth(2)
        .map(PathBuf::from)
        .ok_or_else(|| invalid("trusted launcher report path"))?;
    let status = fs::read_to_string("/proc/self/status")?;
    let report = format!(
        "uid={}\ngid={}\nnnp={}\ncap_eff={}\ncap_prm={}\ncgroup={}\n",
        unsafe { libc::getuid() },
        unsafe { libc::getgid() },
        status_field(&status, "NoNewPrivs:")?,
        status_field(&status, "CapEff:")?,
        status_field(&status, "CapPrm:")?,
        fs::read_to_string("/proc/self/cgroup")?.trim(),
    );
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(report_path)?
        .write_all(report.as_bytes())?;
    thread::sleep(lifetime);
    Ok(())
}

fn run_workload() -> io::Result<()> {
    let mut args = env::args().skip(2);
    let workload_cgroup = PathBuf::from(args.next().ok_or_else(|| invalid("workload cgroup"))?);
    let workloads_root = PathBuf::from(args.next().ok_or_else(|| invalid("workloads root"))?);
    let marker = PathBuf::from(args.next().ok_or_else(|| invalid("marker path"))?);

    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let status = fs::read_to_string("/proc/self/status")?;
    let nnp = status_field(&status, "NoNewPrivs:")?;
    let cap_eff = status_field(&status, "CapEff:")?;
    let cap_prm = status_field(&status, "CapPrm:")?;
    let membership = fs::read_to_string("/proc/self/cgroup")?;
    if uid != TEST_UID
        || gid != TEST_GID
        || nnp != "1"
        || cap_eff != "0000000000000000"
        || cap_prm != "0000000000000000"
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "privilege drop verification failed",
        ));
    }
    let expected_cgroup = workload_cgroup
        .strip_prefix("/sys/fs/cgroup")
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "unexpected cgroup root"))?;
    if !membership.contains(expected_cgroup.to_string_lossy().as_ref()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "workload ran outside target cgroup",
        ));
    }
    if !write_open_is_denied(workloads_root.join("cgroup.procs")) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "workload can write cgroup.procs",
        ));
    }

    // One descendant is allowed by pids.max=2 (including this process). A
    // second fork must fail while both tasks remain alive.
    let descendant = unsafe { libc::fork() };
    if descendant < 0 {
        return Err(io::Error::last_os_error());
    }
    if descendant == 0 {
        loop {
            unsafe { libc::pause() };
        }
    }
    let denied = unsafe { libc::fork() } < 0
        && io::Error::last_os_error().raw_os_error() == Some(libc::EAGAIN);
    if !denied {
        return Err(io::Error::other("pids.max did not deny an extra process"));
    }
    let report = format!(
        "uid={uid}\ngid={gid}\nnnp={nnp}\ncap_eff={cap_eff}\ncap_prm={cap_prm}\ncgroup={}\nescape_denied=1\ndescendant_pid={descendant}\n",
        membership.trim()
    );
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(marker)?;
    file.write_all(report.as_bytes())?;
    file.sync_all()?;
    loop {
        unsafe { libc::pause() };
    }
}

fn run_native_probe_worker() -> io::Result<()> {
    let report_path = env::args_os()
        .nth(2)
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "worker report path"))?;
    let status = fs::read_to_string("/proc/self/status")?;
    let report = format!(
        "uid={}\ngid={}\nnnp={}\ncap_eff={}\ncap_prm={}\ncgroup={}\n",
        unsafe { libc::getuid() },
        unsafe { libc::getgid() },
        status_field(&status, "NoNewPrivs:")?,
        status_field(&status, "CapEff:")?,
        status_field(&status, "CapPrm:")?,
        fs::read_to_string("/proc/self/cgroup")?.trim(),
    );
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&report_path)?
        .write_all(report.as_bytes())?;
    thread::sleep(Duration::from_millis(1_200));
    Ok(())
}

fn run_native_backend_probe(workload_root: &Path) -> io::Result<()> {
    fs::create_dir_all("/etc")?;
    if !Path::new("/etc/passwd").exists() {
        fs::write(
            "/etc/passwd",
            "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\n",
        )?;
    }
    if !Path::new("/etc/group").exists() {
        fs::write("/etc/group", "root:x:0:\nnobody:x:65534:\n")?;
    }
    let state_dir = Path::new("/var/lib/ozma/native-backend-probe");
    fs::create_dir_all(state_dir)?;
    fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700))?;
    let before: std::collections::BTreeSet<_> = fs::read_dir(workload_root)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<_, _>>()?;
    let worker_report = Path::new("/tmp/native-backend-worker-report");
    let _ = fs::remove_file(worker_report);
    let executable = env::current_exe()?;
    let mut bytes = Vec::new();
    fs::File::open(&executable)?.read_to_end(&mut bytes)?;
    let digest = format!("{:x}", sha2::Sha256::digest(&bytes));
    let mut registry = ArtifactRegistry::new(unsafe { libc::geteuid() });
    registry
        .register(
            RegisteredArtifact::new(
                digest.clone(),
                executable,
                vec![
                    "--native-probe-worker".to_owned(),
                    worker_report.display().to_string(),
                ],
                Default::default(),
            )
            .map_err(|error| io::Error::other(error.to_string()))?,
        )
        .map_err(|error| io::Error::other(error.to_string()))?;
    let manager = CgroupManager::open_delegated(workload_root, unsafe { libc::geteuid() })?;
    {
        let allocator = ozmad::cgroup_v2::WorkloadUidAllocator::open(
            state_dir.join("uid-assignments.json"),
            60_000,
            60_999,
            unsafe { libc::geteuid() },
        )?;
        let mut backend = NativeProcessBackend::open_with_cgroups(
            state_dir.join("native-journal.json"),
            registry,
            manager,
            allocator,
            Limits {
                cpu_quota_us: 50_000,
                cpu_period_us: 100_000,
                memory_max_bytes: 64 * 1024 * 1024,
                pids_max: 8,
            },
        )
        .map_err(|error| io::Error::other(format!("native backend open: {error}")))?;
        let stop_id = WorkloadId::parse("native-stop")
            .map_err(|error| io::Error::other(error.to_string()))?;
        let running = native_desired(stop_id.clone(), 1, DesiredPhase::Running, &digest);
        backend
            .apply(&running)
            .map_err(|error| io::Error::other(format!("native start apply: {error}")))?;
        if backend
            .inspect(&stop_id)
            .map_err(|error| io::Error::other(format!("native start inspect: {error}")))?
            .phase
            != ObservedPhase::Running
        {
            return Err(io::Error::other("native cgroup workload did not run"));
        }
        let report = wait_for_file(worker_report, Duration::from_secs(5))?;
        let stop_identity = verify_native_backend_identity(&report)?;
        let stopped = native_desired(stop_id.clone(), 2, DesiredPhase::Stopped, &digest);
        backend
            .apply(&stopped)
            .map_err(|error| io::Error::other(format!("native stop apply: {error}")))?;
        if backend
            .inspect(&stop_id)
            .map_err(|error| io::Error::other(format!("native stop inspect: {error}")))?
            .phase
            != ObservedPhase::Stopped
        {
            return Err(io::Error::other("native cgroup workload did not stop"));
        }
        fs::remove_file(worker_report)?;

        let natural_id = WorkloadId::parse("native-natural")
            .map_err(|error| io::Error::other(error.to_string()))?;
        let natural = native_desired(natural_id.clone(), 1, DesiredPhase::Running, &digest);
        backend
            .apply(&natural)
            .map_err(|error| io::Error::other(format!("native natural-exit apply: {error}")))?;
        thread::sleep(Duration::from_millis(1_500));
        if backend
            .inspect(&natural_id)
            .map_err(|error| io::Error::other(format!("native natural-exit inspect: {error}")))?
            .phase
            != ObservedPhase::Failed
        {
            return Err(io::Error::other("natural workload exit was not observed"));
        }
        let report = wait_for_file(worker_report, Duration::from_secs(5))?;
        let natural_identity = verify_native_backend_identity(&report)?;
        if stop_identity == natural_identity {
            return Err(io::Error::other(
                "distinct native workloads reused a UID/GID assignment",
            ));
        }
    }
    let after: std::collections::BTreeSet<_> = fs::read_dir(workload_root)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<_, _>>()?;
    if before != after {
        return Err(io::Error::other(
            "native backend left workload cgroup directories behind",
        ));
    }
    fs::remove_dir_all(state_dir)?;
    fs::remove_file(worker_report)?;
    println!("cgroup-v2-native-backend=fd-exec,uid-drop,start-stop-natural-exit-cleanup=passed");
    Ok(())
}

struct ProbeLaunchPolicy;

impl AppLaunchPolicy for ProbeLaunchPolicy {
    fn authorize_launch(&mut self, app_id: &str) -> Result<LaunchAuthorization, BrokerFault> {
        Ok(LaunchAuthorization {
            app_id: app_id.to_owned(),
            context: AppSessionContext {
                app_instance: format!("{app_id}@qemu-probe"),
                session: "session.qemu-probe".into(),
                owner: "owner.qemu-probe".into(),
                artifact_sha256: None,
                settings: None,
                session_log_limits: None,
            },
            operations: vec![Operation::SettingsGet],
        })
    }
}

fn run_trusted_launcher_probe(workload_root: &Path) -> io::Result<()> {
    let state_dir = Path::new("/var/lib/ozma/trusted-launcher-probe");
    fs::create_dir_all(state_dir)?;
    fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700))?;
    let before: std::collections::BTreeSet<_> = fs::read_dir(workload_root)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<_, _>>()?;
    let worker_report = Path::new("/tmp/trusted-launcher-worker-report");
    let _ = fs::remove_file(worker_report);
    let executable = env::current_exe()?;
    let mut bytes = Vec::new();
    fs::File::open(&executable)?.read_to_end(&mut bytes)?;
    let digest = format!("{:x}", sha2::Sha256::digest(&bytes));
    let manager = CgroupManager::open_delegated(workload_root, unsafe { libc::geteuid() })?;
    let allocator = ozmad::cgroup_v2::WorkloadUidAllocator::open(
        state_dir.join("uid-assignments.json"),
        61_000,
        61_999,
        unsafe { libc::geteuid() },
    )?;
    let mut launcher = TrustedAppLauncher::new(
        manager,
        allocator,
        Limits {
            cpu_quota_us: 50_000,
            cpu_period_us: 100_000,
            memory_max_bytes: 64 * 1024 * 1024,
            pids_max: 8,
        },
    )?;
    let stop_spec = TrustedAppSpec::new(
        "app.probe.stop",
        &executable,
        digest.clone(),
        vec![
            "--launcher-stop-worker".into(),
            worker_report.display().to_string(),
        ],
        Default::default(),
        vec![Operation::SettingsGet],
    )?;
    launcher.register(stop_spec)?;
    let mut policy = ProbeLaunchPolicy;
    let stop_pid = launcher.launch("app.probe.stop", &mut policy)?;
    let stop_report = wait_for_file(worker_report, Duration::from_secs(5))?;
    let stop_identity = verify_launcher_identity(&stop_report)?;
    let peer = PeerCredentials {
        pid: stop_pid,
        uid: stop_identity.0,
        gid: stop_identity.1,
    };
    let allowed_request = BrokerRequest {
        protocol_version: ozmad::broker::PROTOCOL_VERSION,
        request_id: "launcher-allowed".into(),
        operation: Operation::SettingsGet,
        payload: StrictJson(serde_json::Value::Null),
    };
    let expected_context = AppSessionContext {
        app_instance: "app.probe.stop@qemu-probe".into(),
        session: "session.qemu-probe".into(),
        owner: "owner.qemu-probe".into(),
        artifact_sha256: None,
        session_log_limits: None,
        settings: None,
    };
    if launcher.sessions_mut().authorize(peer, &allowed_request) != Ok(expected_context) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "launched app session was not bound before execution",
        ));
    }
    let denied_request = BrokerRequest {
        request_id: "launcher-denied".into(),
        operation: Operation::SettingsPut,
        ..allowed_request.clone()
    };
    if launcher.sessions_mut().authorize(peer, &denied_request) != Err(BrokerFault::Denied) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "launched app exceeded its operation grant",
        ));
    }
    launcher.stop(stop_pid, Duration::from_secs(3))?;
    if launcher.sessions_mut().authorize(peer, &allowed_request) != Err(BrokerFault::Denied) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "stopped app session was not revoked",
        ));
    }
    fs::remove_file(worker_report)?;

    launcher.register(TrustedAppSpec::new(
        "app.probe.natural",
        &executable,
        digest,
        vec![
            "--launcher-natural-worker".into(),
            worker_report.display().to_string(),
        ],
        Default::default(),
        vec![Operation::SettingsGet],
    )?)?;
    let natural_pid = launcher.launch("app.probe.natural", &mut policy)?;
    let natural_report = wait_for_file(worker_report, Duration::from_secs(5))?;
    let natural_identity = verify_launcher_identity(&natural_report)?;
    if stop_identity == natural_identity {
        return Err(io::Error::other(
            "separate trusted app launches reused a UID/GID assignment",
        ));
    }
    let natural_peer = PeerCredentials {
        pid: natural_pid,
        uid: natural_identity.0,
        gid: natural_identity.1,
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut reaped = Vec::new();
    while Instant::now() < deadline && reaped.is_empty() {
        reaped = launcher.reap_exited(Duration::from_secs(2))?;
        if reaped.is_empty() {
            thread::sleep(Duration::from_millis(10));
        }
    }
    if reaped != vec![(natural_pid, "app.probe.natural".into())]
        || launcher
            .sessions_mut()
            .authorize(natural_peer, &allowed_request)
            != Err(BrokerFault::Denied)
    {
        return Err(io::Error::other(
            "natural app exit did not clean its session and cgroup",
        ));
    }
    fs::remove_file(worker_report)?;
    let after: std::collections::BTreeSet<_> = fs::read_dir(workload_root)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<_, _>>()?;
    if before != after {
        return Err(io::Error::other(
            "trusted launcher left app cgroup directories behind",
        ));
    }
    fs::remove_dir_all(state_dir)?;
    println!("cgroup-v2-trusted-launcher=fd-exec,identity-drop,session-grants,stop-natural-cleanup=passed");
    Ok(())
}

fn verify_launcher_identity(report: &str) -> io::Result<(u32, u32)> {
    let field = |name: &str| {
        report
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name}=")))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("missing {name}")))
    };
    let uid = field("uid")?
        .parse::<u32>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid app UID"))?;
    let gid = field("gid")?
        .parse::<u32>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid app GID"))?;
    if !(61_000..=61_999).contains(&uid) || uid != gid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "trusted app UID/GID outside reserved range",
        ));
    }
    for (name, expected) in [
        ("nnp", "1"),
        ("cap_eff", "0000000000000000"),
        ("cap_prm", "0000000000000000"),
    ] {
        if field(name)? != expected {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("trusted app {name} was not enforced"),
            ));
        }
    }
    if !field("cgroup")?.contains("/ozma-workloads/app-") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "trusted app did not start in its private cgroup",
        ));
    }
    Ok((uid, gid))
}

fn verify_native_backend_identity(report: &str) -> io::Result<(u32, u32)> {
    let field = |name: &str| {
        report
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name}=")))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("missing {name}")))
    };
    let uid = field("uid")?
        .parse::<u32>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid workload UID"))?;
    let gid = field("gid")?
        .parse::<u32>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid workload GID"))?;
    if !(60_000..=60_999).contains(&uid) || !(60_000..=60_999).contains(&gid) || uid != gid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("native workload identity outside reserved range: uid={uid} gid={gid}"),
        ));
    }
    for (name, expected) in [
        ("nnp", "1"),
        ("cap_eff", "0000000000000000"),
        ("cap_prm", "0000000000000000"),
    ] {
        if field(name)? != expected {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("native workload {name} was not enforced"),
            ));
        }
    }
    if !field("cgroup")?.contains("/ozma-workloads/w-") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "native workload did not start inside its workload cgroup",
        ));
    }
    Ok((uid, gid))
}

fn native_desired(
    id: WorkloadId,
    revision: u64,
    phase: DesiredPhase,
    digest: &str,
) -> WorkloadDesired {
    WorkloadDesired {
        id,
        revision,
        backend: BackendKind::NativeProcess,
        phase,
        artifact_digest: digest.to_owned(),
        requirements: WorkloadRequirements::default(),
        admission_reservation_id: None,
    }
}

fn drop_privileges(uid: u32, gid: u32, cap_last: u32) -> io::Result<()> {
    if unsafe { libc::setgroups(0, std::ptr::null()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // Drop the bounding set while CAP_SETPCAP is still held, then irreversibly
    // switch all real/effective/saved IDs and clear every capability set.
    const PR_CAPBSET_DROP: libc::c_int = 24;
    for capability in 0..=cap_last {
        if unsafe { libc::prctl(PR_CAPBSET_DROP, capability, 0, 0, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    if unsafe { libc::setresgid(gid, gid, gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::setresuid(uid, uid, uid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    clear_capabilities()?;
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

fn report_child_pid(read_fd: RawFd, write_fd: RawFd) -> io::Result<()> {
    unsafe { libc::close(read_fd) };
    let pid = unsafe { libc::getpid() } as u32;
    let bytes = pid.to_ne_bytes();
    let written =
        unsafe { libc::write(write_fd, bytes.as_ptr().cast::<libc::c_void>(), bytes.len()) };
    let write_error = if written == bytes.len() as isize {
        None
    } else if written < 0 {
        Some(io::Error::last_os_error())
    } else {
        Some(io::Error::new(
            io::ErrorKind::WriteZero,
            "short PID handoff",
        ))
    };
    unsafe { libc::close(write_fd) };
    if let Some(error) = write_error {
        return Err(error);
    }
    Ok(())
}

fn clear_capabilities() -> io::Result<()> {
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    let mut header = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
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
    // SAFETY: Linux capset ABI uses this versioned header and two data words.
    if unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn verify_workload_report(report: &str, cgroup: &Path) -> io::Result<()> {
    for expected in [
        format!("uid={TEST_UID}"),
        format!("gid={TEST_GID}"),
        "nnp=1".to_owned(),
        "cap_eff=0000000000000000".to_owned(),
        "cap_prm=0000000000000000".to_owned(),
        "escape_denied=1".to_owned(),
    ] {
        if !report.lines().any(|line| line == expected) {
            return Err(io::Error::other(format!(
                "missing workload evidence: {expected}; report={report:?}"
            )));
        }
    }
    let expected_path = cgroup
        .strip_prefix("/sys/fs/cgroup")
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "unexpected cgroup root"))?
        .to_string_lossy();
    if !report
        .lines()
        .any(|line| line.starts_with("cgroup=") && line.contains(expected_path.as_ref()))
    {
        return Err(io::Error::other(
            "workload membership did not match created cgroup",
        ));
    }
    Ok(())
}

fn assert_control(path: PathBuf, expected: &str) -> io::Result<()> {
    let actual = fs::read_to_string(path)?;
    if actual.trim() != expected {
        return Err(io::Error::other(format!(
            "control mismatch: expected {expected}, got {}",
            actual.trim()
        )));
    }
    Ok(())
}

fn wait_for_file(path: &Path, timeout: Duration) -> io::Result<String> {
    let deadline = Instant::now() + timeout;
    loop {
        match fs::read_to_string(path) {
            Ok(value) => {
                if !value.is_empty() {
                    return Ok(value);
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "empty report file"));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
}

fn reap_specific_child(pid: libc::pid_t) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut status = 0;
        let result = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if result == pid {
            return Ok(());
        }
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ECHILD) {
                return Err(error);
            }
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "descendant was not reaped",
            ));
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn write_open_is_denied(path: PathBuf) -> bool {
    OpenOptions::new().write(true).open(path).is_err()
}

fn status_field<'a>(status: &'a str, name: &str) -> io::Result<&'a str> {
    status
        .lines()
        .find_map(|line| line.strip_prefix(name).map(str::trim))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing /proc status field"))
}

fn invalid(field: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, field)
}

fn mount(source: &str, target: &str, fs_type: &str, flags: libc::c_ulong) -> io::Result<()> {
    fs::create_dir_all(target)?;
    let source = std::ffi::CString::new(source).unwrap();
    let target_c = std::ffi::CString::new(target).unwrap();
    let fs_type = std::ffi::CString::new(fs_type).unwrap();
    let result = unsafe {
        libc::mount(
            source.as_ptr(),
            target_c.as_ptr(),
            fs_type.as_ptr(),
            flags,
            std::ptr::null(),
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn poweroff_guest() -> ! {
    let _ = io::stdout().flush();
    unsafe {
        libc::sync();
        libc::reboot(libc::RB_POWER_OFF);
    }
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}
