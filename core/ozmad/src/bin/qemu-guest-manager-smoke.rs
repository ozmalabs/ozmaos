#[cfg(not(feature = "qemu-smoke"))]
compile_error!("qemu-guest-manager-smoke requires the qemu-smoke feature");

#[cfg(feature = "qemu-smoke")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use ozmad::qemu_guest_manager::{GuestPhase, QemuGuestConfig, QemuGuestManager};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::thread;
    use std::time::{Duration, Instant};

    let args: Vec<_> = std::env::args_os().collect();
    if args.len() != 7 {
        return Err("usage: qemu-guest-manager-smoke start|adopt QEMU KERNEL INITRAMFS PRIVATE_STATE_ROOT GUEST_ID".into());
    }
    let mode = args[1].to_string_lossy();
    let state_root = PathBuf::from(&args[5]);
    fs::create_dir_all(&state_root)?;
    fs::set_permissions(&state_root, fs::Permissions::from_mode(0o700))?;
    let config = QemuGuestConfig {
        id: args[6].to_string_lossy().into_owned(),
        qemu: fs::canonicalize(&args[2])?,
        kernel: PathBuf::from(&args[3]),
        initramfs: PathBuf::from(&args[4]),
        state_root,
        kernel_cmdline: "console=ttyS0 panic=-1 rdinit=/init".into(),
        memory_mib: 512,
        vcpus: 1,
    };
    match mode.as_ref() {
        "start" => {
            let mut guest = QemuGuestManager::start(config)?;
            let deadline = Instant::now() + Duration::from_secs(30);
            let marker = "ozmad-broker: owner-UID read-only health socket ready";
            loop {
                if fs::read_to_string(guest.serial_log_path())
                    .unwrap_or_default()
                    .contains(marker)
                {
                    break;
                }
                if Instant::now() >= deadline {
                    let _ = guest.stop();
                    return Err(format!("guest did not emit boot marker: {marker}").into());
                }
                thread::sleep(Duration::from_millis(20));
            }
            guest.pause()?;
            if guest.phase() != GuestPhase::Paused {
                let _ = guest.stop();
                return Err("guest did not persist paused state".into());
            }
            println!("result=passed initial manager booted and paused QEMU guest");
            println!("manager_handoff=guest remains alive for fresh-process adoption");
        }
        "adopt" => {
            let mut guest = QemuGuestManager::reopen(config)?;
            if guest.phase() != GuestPhase::Paused {
                return Err("adopted guest was not paused".into());
            }
            guest.resume()?;
            if guest.phase() != GuestPhase::Running {
                let _ = guest.stop();
                return Err("guest did not persist running state".into());
            }
            guest.stop()?;
            if guest.phase() != GuestPhase::Stopped {
                return Err("guest did not persist stopped state".into());
            }
            println!(
                "result=passed fresh manager adopted by process identity and stopped QEMU guest"
            );
        }
        _ => return Err("manager mode must be start or adopt".into()),
    }
    println!("classification=development-only qualification=none");
    Ok(())
}

#[cfg(not(feature = "qemu-smoke"))]
fn main() {}
