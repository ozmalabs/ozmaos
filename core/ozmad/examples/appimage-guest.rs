//! Development bridge for the SDK-staged AppImage initramfs only.
use ozmad::qemu_guest_manager::QemuGuestConfig;
use ozmad::qemu_workload_backend::{reconcile_installation, QemuVmArtifact};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

// The catalog trusts its host account. Record termination and reservation
// release, never the application's exit status or health.
fn record_stop(root: &Path, key: &str, revision: u64, token: &str) -> std::io::Result<()> {
    let tmp = root.join(format!(".{token}.pending"));
    let mut file = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    writeln!(file, "ozma-appimage-stopped-v1 {key} {revision} {token}")?;
    file.sync_all()?;
    fs::rename(tmp, root.join(format!("{token}.stopped")))?;
    File::open(root)?.sync_all()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [qemu, kernel, initramfs, state_root, rest @ ..] = args.as_slice() else {
        return Err(
            "expected QEMU KERNEL INITRAMFS PRIVATE_STATE [INSTALLATION CATALOG REVISION TOKEN]"
                .into(),
        );
    };
    let catalog = match rest {
        [] => None,
        [key, root, revision, token] => {
            let key = key.to_str().ok_or("invalid installation ID")?;
            let token = token.to_str().ok_or("invalid run token")?;
            let revision = revision
                .to_str()
                .ok_or("invalid revision")?
                .parse::<u64>()?;
            let root = Path::new(root);
            let meta = fs::symlink_metadata(root)?;
            if !meta.is_dir()
                || meta.mode() & 0o077 != 0
                || meta.uid() != unsafe { libc::geteuid() }
                || revision == 0
                || token.len() != 32
                || !token.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err("invalid catalog receipt binding".into());
            }
            Some((key, root, revision, token))
        }
        _ => return Err("unexpected arguments".into()),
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
    let serial = reconcile_installation(artifact, Default::default(), catalog.map(|c| c.0))?;
    if let Some((key, root, revision, token)) = catalog {
        record_stop(root, key, revision, token)?;
    }
    std::io::stdout().write_all(&serial)?;
    Ok(())
}
