//! Development bridge for the SDK-staged AppImage initramfs only.
use ozmad::ozmafs::LocalItemStore;
use ozmad::qemu_guest_manager::QemuGuestConfig;
use ozmad::qemu_workload_backend::{reconcile_installation, QemuVmArtifact};
use std::fs::{self, File};
use std::io::{Read, Write};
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
    documents: Option<&[u8]>,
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
        if let Some(snapshot) = documents {
            writeln!(file, "documents:{}", snapshot.len())?;
            file.write_all(snapshot)?;
        }
    }
    file.sync_all()?;
    fs::rename(tmp, root.join(format!("{token}.stopped")))?;
    File::open(root)?.sync_all()
}

const MAX_SNAPSHOT: usize = 132 * 1024;

fn valid_snapshot(snapshot: &[u8]) -> bool {
    if snapshot.len() > MAX_SNAPSHOT || (!snapshot.is_empty() && !snapshot.ends_with(b"\n")) {
        return false;
    }
    let Ok(text) = std::str::from_utf8(snapshot) else {
        return false;
    };
    let mut names = std::collections::BTreeSet::new();
    let mut total = 0;
    for line in text.split_terminator('\n') {
        let Some((name, data)) = line.split_once(':') else {
            return false;
        };
        total += data.len();
        if !(1..=64).contains(&name.len())
            || !name.as_bytes()[0].is_ascii_alphanumeric()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || !names.insert(name)
            || names.len() > 32
            || total > 131072
            || data.len() % 2 != 0
            || !data
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return false;
        }
    }
    true
}

fn documents(serial: &[u8]) -> Option<Vec<u8>> {
    let mut snapshot = Vec::new();
    let mut ended = false;
    for raw in serial.split(|&b| b == b'\n') {
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if let Some(row) = line.strip_prefix(b"ozma-doc:") {
            if ended {
                return None;
            }
            snapshot.extend_from_slice(row);
            snapshot.push(b'\n');
        } else if line == b"ozma-doc-end" {
            if ended {
                return None;
            }
            ended = true;
        }
    }
    (ended && valid_snapshot(&snapshot)).then_some(snapshot)
}

fn store_error(e: ozmad::ozmafs::StoreError) -> std::io::Error {
    std::io::Error::other(format!("OzmaFS: {e:?}"))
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
    if let [op, root, key, version, token] = args.as_slice() {
        if op == "documents" {
            let owner = key.to_str().ok_or("invalid owner")?;
            let revision = version.to_str().ok_or("invalid revision")?.parse::<u64>()?;
            let request = token.to_str().ok_or("invalid request")?;
            let valid = |s: &str| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit());
            if !valid(owner) || (!matches!(request, "read" | "history") && !valid(request)) {
                return Err("invalid identity".into());
            }
            let mut store =
                LocalItemStore::open(Path::new(root).join(format!("documents-{owner}")))
                    .map_err(store_error)?;
            if request == "history" {
                let page = store
                    .committed_feed(owner, revision, 64)
                    .map_err(store_error)?;
                serde_json::to_writer(std::io::stdout().lock(), &page)?;
            } else if request == "read" {
                let value = store
                    .get(owner, "documents", Some(revision))
                    .map_err(store_error)?;
                if !valid_snapshot(&value.bytes) {
                    return Err("invalid stored documents".into());
                }
                std::io::stdout().write_all(&value.bytes)?;
            } else {
                let mut snapshot = Vec::new();
                std::io::stdin()
                    .take(MAX_SNAPSHOT as u64 + 1)
                    .read_to_end(&mut snapshot)?;
                if !valid_snapshot(&snapshot) {
                    return Err("invalid document snapshot".into());
                }
                let receipt = store
                    .put(owner, "documents", request, revision, &snapshot)
                    .map_err(store_error)?;
                println!("{}", receipt.revision.ok_or("missing committed revision")?);
            }
            return Ok(());
        }
    }
    let [qemu, kernel, initramfs, state_root, rest @ ..] = args.as_slice() else {
        return Err(
            "expected QEMU KERNEL INITRAMFS PRIVATE_STATE [INSTALLATION CATALOG REVISION TOKEN]"
                .into(),
        );
    };
    let live = rest.len() == 5 && rest[4] == "live-mount";
    let catalog = match if live { &rest[..4] } else { rest } {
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
        let snapshot = if live { None } else { documents(&serial) };
        let frame = settings(&serial).filter(|_| snapshot.is_some());
        record_stop(root, key, revision, token, frame, snapshot.as_deref())?;
        if !live
            && frame.is_none()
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
    use super::{settings, valid_snapshot};

    #[test]
    fn document_snapshot_limits() {
        assert!(valid_snapshot(b""));
        assert!(valid_snapshot(b"a.txt:00ff\nb:\n"));
        for bad in [
            "../x:00\n",
            "a/b:00\n",
            ".env:00\n",
            "a:00\na:01\n",
            "a:ff",
            "a:0\n",
            "a:zz\n",
        ] {
            assert!(!valid_snapshot(bad.as_bytes()));
        }
        let files = (0..33).map(|n| format!("file{n}:00\n")).collect::<String>();
        assert!(!valid_snapshot(files.as_bytes()));
        assert!(valid_snapshot(
            format!("a:{}\n", "ff".repeat(65536)).as_bytes()
        ));
        assert!(!valid_snapshot(
            format!("a:{}\nb:ff\n", "ff".repeat(65536)).as_bytes()
        ));
    }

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
