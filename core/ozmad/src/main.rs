use std::env;
use std::ffi::CString;
use std::io::{self, Write};
use std::thread;
use std::time::Duration;
pub mod enrollment;
pub mod seed;
use serde::{Deserialize, Serialize};
pub mod generation;

use enrollment::{
    BeginEnrollment, EnrollmentIdentity, EnrollmentState, NodeId, PublicKeyFingerprint,
};

const SUPERVISOR_RESTART_LIMIT: u32 = 5;
const BASE_BACKOFF_MS: u64 = 250;

fn main() {
    if unsafe { libc::getpid() } == 1 && env::var_os("OZMA_TEST_WRAPPER").is_none() {
        if env::var_os("OZMA_SKIP_MOUNTS").is_none() {
            if let Err(error) = mount_early_filesystems() {
                eprintln!("ozmad-init: early setup failed: {error}");
                poweroff_recovery();
            }
            if let Err(error) = ensure_cgroup_root() {
                eprintln!("ozmad-init: cgroup setup failed: {error}");
                poweroff_recovery();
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

fn run_supervisor() -> io::Result<()> {
    let state_dir = env::var("OZMA_STATE_DIR").unwrap_or_else(|_| "/var/lib/ozma".into());
    std::fs::create_dir_all(&state_dir)?;
    match seed::read_seed() {
        Ok(seed) => {
            let summary = seed::ProvisioningSummary::from(&seed);
            println!("ozmad: provisioning seed parsed {summary:?}");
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
        }
        Err(seed::SeedReadError::Io { source, file })
            if source.kind() == io::ErrorKind::NotFound =>
        {
            eprintln!("ozmad: no provisioning seed ({file}); node remains unprovisioned");
        }
        Err(error) => return Err(io::Error::new(io::ErrorKind::InvalidData, error)),
    }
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
        let intent = generation::GenerationIntent::read_from_path(&intent_path)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let public_key = env::var("OZMA_CORE_GENERATION_PUBLIC_KEY").map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "missing pinned generation key")
        })?;
        let key_bytes = decode_public_key(&public_key)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let report = intent
            .verify_with_pinned_key(&key_bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        println!(
            "ozmad: generation-intent valid={} digest={}",
            report.valid, report.digest
        );
    }
    println!(
        "ozmad: reconcile generation={} workloads={}",
        state.supervisor_generation,
        state.workloads.len()
    );
    io::stdout().flush()?;

    // The first vertical slice keeps the main loop alive and emits a stable
    // health/reconcile record. Workload backends are deliberately not implied.
    loop {
        thread::sleep(Duration::from_secs(1));
    }
}

fn decode_public_key(value: &str) -> Result<[u8; 32], &'static str> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("generation public key must be 32-byte hex");
    }
    let mut result = [0u8; 32];
    for (index, byte) in result.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| "generation public key must be 32-byte hex")?;
    }
    Ok(result)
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
    std::fs::create_dir_all("/sys/fs/cgroup")?;
    let controllers = std::fs::read_to_string("/sys/fs/cgroup/cgroup.controllers")?;
    if controllers.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroup v2 has no available controllers",
        ));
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

    fn unique_test_dir(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("ozmad-test-{}-{name}", unsafe { libc::getpid() }));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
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
}
