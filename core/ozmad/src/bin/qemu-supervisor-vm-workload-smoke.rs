#[cfg(not(feature = "qemu-smoke"))]
compile_error!("qemu-supervisor-vm-workload-smoke requires the qemu-smoke feature");

#[cfg(feature = "qemu-smoke")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use ozmad::qemu_guest_manager::QemuGuestConfig;
    use ozmad::qemu_workload_backend::{QemuVmArtifact, QemuVmWorkloadBackend};
    use ozmad::workload::{
        reconcile_system_owned_once, BackendKind, DesiredPhase, LocalWorkloadStore, ObservedPhase,
        WorkloadId,
    };
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    let args: Vec<_> = std::env::args_os().collect();
    if args.len() != 6 {
        return Err("usage: qemu-supervisor-vm-workload-smoke seed|set-stop|start|adopt-stop QEMU KERNEL INITRAMFS PRIVATE_STATE_ROOT".into());
    }
    let mode = args[1].to_string_lossy();
    if mode != "seed" && mode != "set-stop" && mode != "start" && mode != "adopt-stop" {
        return Err("mode must be seed, set-stop, start, or adopt-stop".into());
    }
    let root = PathBuf::from(&args[5]);
    fs::create_dir_all(&root)?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
    let vm_state = root.join("vm-state");
    fs::create_dir_all(&vm_state)?;
    fs::set_permissions(&vm_state, fs::Permissions::from_mode(0o700))?;
    fs::create_dir_all(&vm_state)?;
    fs::set_permissions(&vm_state, fs::Permissions::from_mode(0o700))?;
    let inputs = root.join("inputs");
    fs::create_dir_all(&inputs)?;
    fs::set_permissions(&inputs, fs::Permissions::from_mode(0o700))?;
    let qemu = inputs.join("qemu-system-x86_64");
    let kernel = inputs.join("kernel");
    let initramfs = inputs.join("initramfs");
    if mode == "seed" || mode == "start" {
        fs::copy(fs::canonicalize(&args[2])?, &qemu)?;
        fs::copy(&args[3], &kernel)?;
        fs::copy(&args[4], &initramfs)?;
        fs::set_permissions(&qemu, fs::Permissions::from_mode(0o555))?;
        fs::set_permissions(&kernel, fs::Permissions::from_mode(0o444))?;
        fs::set_permissions(&initramfs, fs::Permissions::from_mode(0o444))?;
    }
    let artifact = QemuVmArtifact::new(QemuGuestConfig {
        id: "unused-template-id".into(),
        qemu,
        kernel,
        initramfs,
        // Match the Supervisor config loader: guest state directories are
        // derived from this root and the guest ID by QemuGuestManager.
        state_root: vm_state.clone(),
        kernel_cmdline: "console=ttyS0 panic=-1 rdinit=/init".into(),
        memory_mib: 512,
        vcpus: 1,
    })?;
    let id = WorkloadId::parse("qemu-vm-lifecycle-smoke")?;
    let mut store = LocalWorkloadStore::open(root.join("workloads-v1.json"))?;
    if mode == "set-stop" {
        let desired = store
            .snapshot()
            .desired(&id)
            .ok_or("missing persisted workload")?;
        store.set_desired(
            id.clone(),
            BackendKind::VirtualMachine,
            DesiredPhase::Stopped,
            desired.artifact_digest.clone(),
        )?;
        println!("result=desired_stopped system_owned=true reconcile_by_supervisor=true");
        return Ok(());
    }
    if mode == "seed" || mode == "start" {
        if store.snapshot().desired(&id).is_some() {
            return Err("workload already exists in smoke state".into());
        }
        store.set_desired(
            id.clone(),
            BackendKind::VirtualMachine,
            DesiredPhase::Running,
            artifact.digest(),
        )?;
    } else {
        let desired = store
            .snapshot()
            .desired(&id)
            .ok_or("missing persisted workload")?;
        if desired.phase != DesiredPhase::Running || desired.artifact_digest != artifact.digest() {
            return Err("persisted workload does not match the running smoke artifact".into());
        }
    }

    if mode == "seed" {
        println!("result=seeded desired_running=true system_owned=true");
        println!("artifact_digest={}", artifact.digest());
        return Ok(());
    }

    let mut backend = QemuVmWorkloadBackend::open(vm_state.join("workloads-v1.json"), [artifact])?;
    reconcile_system_owned_once(&mut store, &mut backend)?;
    let observed = store
        .snapshot()
        .observed(&id)
        .ok_or("missing observed state")?;
    if observed.phase != ObservedPhase::Running {
        return Err(format!(
            "system workload was not running after reconcile: {:?}",
            observed.phase
        )
        .into());
    }
    if mode == "start" {
        println!("result=running system_owned=true backend=qemu_vm_development");
        println!(
            "handoff=stop this process; QEMU remains owned by the persistent workload journal"
        );
        return Ok(());
    }

    // The preceding invocation has exited, so this pass proves the backend
    // reopened and adopted its own QEMU child before the system desired state
    // is changed to Stopped.
    let digest = store
        .snapshot()
        .desired(&id)
        .unwrap()
        .artifact_digest
        .clone();
    store.set_desired(
        id.clone(),
        BackendKind::VirtualMachine,
        DesiredPhase::Stopped,
        digest,
    )?;
    reconcile_system_owned_once(&mut store, &mut backend)?;
    let observed = store
        .snapshot()
        .observed(&id)
        .ok_or("missing stopped state")?;
    if observed.phase != ObservedPhase::Stopped {
        return Err(format!("system workload did not stop cleanly: {:?}", observed.phase).into());
    }
    println!("result=passed cross_process_adopt=true stopped=true system_owned=true");
    println!("classification=development-only qualification=none");
    Ok(())
}

#[cfg(not(feature = "qemu-smoke"))]
fn main() {}
