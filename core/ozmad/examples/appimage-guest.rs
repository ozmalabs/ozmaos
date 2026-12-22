//! Development bridge for the SDK-staged AppImage initramfs only.
use ozmad::qemu_guest_manager::QemuGuestConfig;
use ozmad::qemu_workload_backend::{reconcile_disposable, QemuVmArtifact};
use std::io::Write;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [qemu, kernel, initramfs, state_root] = args.as_slice() else {
        return Err("expected QEMU KERNEL INITRAMFS PRIVATE_STATE".into());
    };
    let artifact = QemuVmArtifact::new(QemuGuestConfig {
        id: "appimage".into(),
        qemu: qemu.into(),
        kernel: kernel.into(),
        initramfs: initramfs.into(),
        state_root: state_root.into(),
        kernel_cmdline: "console=ttyS0 quiet panic=-1 rdinit=/init".into(),
        memory_mib: 512,
        vcpus: 1,
    })?;
    let serial = reconcile_disposable(artifact, Default::default())?;
    std::io::stdout().write_all(&serial)?;
    Ok(())
}
