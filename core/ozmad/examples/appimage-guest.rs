//! Development bridge for the SDK-staged AppImage initramfs only.
use ozmad::qemu_guest_manager::QemuGuestConfig;
use ozmad::qemu_workload_backend::{reconcile_installation, QemuVmArtifact};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

// The catalog trusts its host account. Record termination and reservation
// release, never the application's exit status or health.
fn record_stop(
    root: &Path,
    key: &str,
    revision: u64,
    token: &str,
    settings: Option<&[u8]>,
) -> std::io::Result<()> {
    let tmp = root.join(format!(".{token}.pending"));
    let mut file = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    writeln!(file, "ozma-appimage-stopped-v1 {key} {revision} {token}")?;
    if let Some(value) = settings {
        file.write_all(b"settings:")?;
        file.write_all(value)?;
        file.write_all(b"\n")?;
    }
    file.sync_all()?;
    fs::rename(tmp, root.join(format!("{token}.stopped")))?;
    File::open(root)?.sync_all()
}

// Guest output is untrusted data. Only the host supplies the receipt binding.
fn settings(serial: &[u8]) -> Option<&[u8]> {
    let mut lines = serial
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .filter(|line| line.starts_with(b"ozma-guest:") || line.starts_with(b"ozma-state:"));
    let (Some(b"ozma-guest: starting"), Some(payload), Some(b"ozma-guest: exit=0"), None) =
        (lines.next(), lines.next(), lines.next(), lines.next())
    else {
        return None;
    };
    let bytes = payload.strip_prefix(b"ozma-state:")?;
    if bytes.len() % 2 != 0
        || bytes.len() > 8192
        || !bytes
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return None;
    }
    Some(bytes)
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
        let frame = settings(&serial);
        record_stop(root, key, revision, token, frame)?;
        if frame.is_none()
            && serial
                .split(|&b| b == b'\n')
                .any(|line| line.starts_with(b"ozma-guest: exit=0"))
        {
            std::io::stdout().write_all(b"ozma-guest: invalid settings\n")?;
            return Ok(());
        }
    }
    // Keep private guest payloads out of the caller's diagnostic stream.
    let mut out = std::io::stdout().lock();
    for line in serial.split(|&b| b == b'\n') {
        if line.starts_with(b"ozma-guest:") {
            out.write_all(line)?;
            out.write_all(b"\n")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::settings;

    #[test]
    fn only_one_bounded_successful_frame_can_change_settings() {
        let frame = |value: &str, status| {
            format!("ozma-guest: starting\r\nozma-state:{value}\r\nozma-guest: exit={status}\r\n")
        };
        for value in ["", "00ff", &"ab".repeat(4096)] {
            assert_eq!(settings(frame(value, 0).as_bytes()), Some(value.as_bytes()));
        }
        for value in ["a", "gg", "00\nozma-state:ff", &"00".repeat(4097)] {
            assert_eq!(settings(frame(value, 0).as_bytes()), None);
        }
        assert_eq!(settings(frame("abcd", 23).as_bytes()), None);
    }
}
