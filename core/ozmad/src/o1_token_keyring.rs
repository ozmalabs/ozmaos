//! Explicit root-owned O1 token-wrapping keyring.
//!
//! This is a separate O1-only key store. It does not use the node identity,
//! A4 provider-grant, or A6 signing keys. Runtime opening never provisions a
//! key; administrators must invoke `provision_root_owned` explicitly.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

const FORMAT_VERSION: u32 = 1;
const MAX_FILE_BYTES: u64 = 64 * 1024;
const MAX_KEYS: usize = 16;
const MAX_NONCES_PER_KEY: u64 = 1_000_000;
const KEY_BYTES: usize = 32;
const KEY_DOMAIN: &[u8] = b"ozmaos.o1-token-wrap-key-id.v1\0";
const FILE_DOMAIN: &[u8] = b"ozmaos.o1-token-wrap-keyring.v1\0";

#[derive(Debug)]
pub enum KeyringError {
    Io(io::Error),
    Unsafe,
    Corrupt,
    AlreadyProvisioned,
    Full,
    KeyUnavailable,
}

impl std::fmt::Display for KeyringError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Io(_) => "O1 token keyring I/O failure",
            Self::Unsafe => "O1 token keyring path is unsafe",
            Self::Corrupt => "O1 token keyring is corrupt",
            Self::AlreadyProvisioned => "O1 token keyring already exists",
            Self::Full => "O1 token keyring rotation limit reached",
            Self::KeyUnavailable => "O1 token wrapping key is unavailable",
        })
    }
}

impl std::error::Error for KeyringError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for KeyringError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyRecordJson {
    key_id: String,
    key_hex: String,
    nonce_uses: u64,
}

impl Drop for KeyRecordJson {
    fn drop(&mut self) {
        self.key_hex.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotJson {
    format_version: u32,
    active_key_id: String,
    keys: Vec<KeyRecordJson>,
}

struct WrappingKey {
    key: Zeroizing<[u8; KEY_BYTES]>,
    nonce_uses: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeJson {
    format_version: u32,
    checksum: String,
    snapshot: SnapshotJson,
}

/// A single-writer keyring held for the lifetime of an O1 grant registry.
/// Rotation cannot race grant issuance because both require this lock.
pub struct O1TokenKeyring {
    path: PathBuf,
    owner_uid: u32,
    active_key_id: String,
    keys: BTreeMap<String, WrappingKey>,
    #[cfg(unix)]
    _lock: File,
}

impl std::fmt::Debug for O1TokenKeyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("O1TokenKeyring")
            .field("path", &self.path)
            .field("active_key_id", &self.active_key_id)
            .field("key_count", &self.keys.len())
            .finish_non_exhaustive()
    }
}

impl O1TokenKeyring {
    /// Explicitly provision a new keyring. This never overwrites an existing
    /// file and is intentionally not called by runtime open paths.
    #[cfg(unix)]
    pub fn provision_root_owned(path: impl Into<PathBuf>) -> Result<String, KeyringError> {
        if unsafe { libc::geteuid() } != 0 {
            return Err(KeyringError::Unsafe);
        }
        Self::provision(path.into(), 0)
    }

    #[cfg(not(unix))]
    pub fn provision_root_owned(_path: impl Into<PathBuf>) -> Result<String, KeyringError> {
        Err(KeyringError::Unsafe)
    }

    /// Open an already-provisioned root-owned keyring and hold its exclusive
    /// lock. Missing or invalid material fails closed; no fallback key exists.
    #[cfg(unix)]
    pub fn open_root_owned(path: impl Into<PathBuf>) -> Result<Self, KeyringError> {
        if unsafe { libc::geteuid() } != 0 {
            return Err(KeyringError::Unsafe);
        }
        Self::open(path.into(), 0)
    }

    #[cfg(not(unix))]
    pub fn open_root_owned(_path: impl Into<PathBuf>) -> Result<Self, KeyringError> {
        Err(KeyringError::Unsafe)
    }

    /// Rotate explicitly while the O1 runtime is stopped. The old key remains
    /// available so exact retries for still-live grants continue to work.
    /// Rotation fails at `MAX_KEYS`; retiring an old key must first be checked
    /// against the grant registry by its single owner.
    #[cfg(unix)]
    pub fn rotate_root_owned(path: impl AsRef<Path>) -> Result<String, KeyringError> {
        if unsafe { libc::geteuid() } != 0 {
            return Err(KeyringError::Unsafe);
        }
        Self::rotate(path.as_ref(), 0)
    }

    #[cfg(not(unix))]
    pub fn rotate_root_owned(_path: impl AsRef<Path>) -> Result<String, KeyringError> {
        Err(KeyringError::Unsafe)
    }

    fn provision(path: PathBuf, owner_uid: u32) -> Result<String, KeyringError> {
        validate_parent(&path, owner_uid)?;
        match fs::symlink_metadata(&path) {
            Ok(_) => return Err(KeyringError::AlreadyProvisioned),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(KeyringError::Io(error)),
        }
        let _lock = open_lock(&path, owner_uid)?;
        recover_stale_temps(&path, owner_uid)?;
        if fs::symlink_metadata(&path).is_ok() {
            return Err(KeyringError::AlreadyProvisioned);
        }
        let record = random_key_record()?;
        let key_id = record.key_id.clone();
        let snapshot = SnapshotJson {
            format_version: FORMAT_VERSION,
            active_key_id: key_id.clone(),
            keys: vec![record],
        };
        write_snapshot(&path, owner_uid, snapshot, true)?;
        Ok(key_id)
    }

    fn open(path: PathBuf, owner_uid: u32) -> Result<Self, KeyringError> {
        validate_parent(&path, owner_uid)?;
        let lock = open_lock(&path, owner_uid)?;
        recover_stale_temps(&path, owner_uid)?;
        let snapshot = read_snapshot(&path, owner_uid)?;
        let mut keys = BTreeMap::new();
        for mut record in snapshot.keys {
            let bytes = decode_key_hex(&record.key_hex)?;
            record.key_hex.zeroize();
            if key_id(&bytes) != record.key_id
                || record.nonce_uses > MAX_NONCES_PER_KEY
                || keys
                    .insert(
                        record.key_id.clone(),
                        WrappingKey {
                            key: Zeroizing::new(bytes),
                            nonce_uses: record.nonce_uses,
                        },
                    )
                    .is_some()
            {
                return Err(KeyringError::Corrupt);
            }
        }
        if !keys.contains_key(&snapshot.active_key_id) {
            return Err(KeyringError::Corrupt);
        }
        Ok(Self {
            path,
            owner_uid,
            active_key_id: snapshot.active_key_id,
            keys,
            #[cfg(unix)]
            _lock: lock,
        })
    }

    fn rotate(path: &Path, owner_uid: u32) -> Result<String, KeyringError> {
        validate_parent(path, owner_uid)?;
        let _lock = open_lock(path, owner_uid)?;
        recover_stale_temps(path, owner_uid)?;
        let mut snapshot = read_snapshot(path, owner_uid)?;
        if snapshot.keys.len() >= MAX_KEYS {
            return Err(KeyringError::Full);
        }
        let record = random_key_record()?;
        let key_id = record.key_id.clone();
        if snapshot.keys.iter().any(|entry| entry.key_id == key_id) {
            return Err(KeyringError::Corrupt);
        }
        snapshot.keys.push(record);
        snapshot.active_key_id = key_id.clone();
        write_snapshot(path, owner_uid, snapshot, false)?;
        Ok(key_id)
    }

    pub(crate) fn active_key_id(&self) -> &str {
        &self.active_key_id
    }

    pub(crate) fn key(&self, key_id: &str) -> Result<&[u8; KEY_BYTES], KeyringError> {
        self.keys
            .get(key_id)
            .map(|key| &*key.key)
            .ok_or(KeyringError::KeyUnavailable)
    }

    /// Reserve a fresh randomized nonce under the active key. The use counter
    /// is durably advanced before the nonce is returned; each key is capped at
    /// one million seals, bounding the 96-bit random-nonce collision risk.
    pub(crate) fn allocate_nonce(&mut self) -> Result<[u8; 12], KeyringError> {
        let active_key_id = self.active_key_id.clone();
        let active = self
            .keys
            .get_mut(&active_key_id)
            .ok_or(KeyringError::KeyUnavailable)?;
        if active.nonce_uses >= MAX_NONCES_PER_KEY {
            return Err(KeyringError::Full);
        }
        let mut nonce = [0u8; 12];
        aws_lc_rs::rand::fill(&mut nonce).map_err(|_| KeyringError::KeyUnavailable)?;
        active.nonce_uses += 1;
        let snapshot = self.snapshot_json();
        write_snapshot(&self.path, self.owner_uid, snapshot, false)?;
        Ok(nonce)
    }

    /// Remove keys only after the grant owner has proven that no live grant
    /// still needs exact-token replay under them. The active key is retained.
    #[allow(dead_code)] // Called through the grant registry's trusted owner API.
    pub(crate) fn retain_keys(
        &mut self,
        referenced_key_ids: &std::collections::BTreeSet<String>,
    ) -> Result<Vec<String>, KeyringError> {
        let mut keep = referenced_key_ids.clone();
        keep.insert(self.active_key_id.clone());
        let removed: Vec<String> = self
            .keys
            .keys()
            .filter(|id| !keep.contains(*id))
            .cloned()
            .collect();
        if removed.is_empty() {
            return Ok(removed);
        }
        let mut snapshot = read_snapshot(&self.path, self.owner_uid)?;
        snapshot.keys.retain(|record| keep.contains(&record.key_id));
        write_snapshot(&self.path, self.owner_uid, snapshot, false)?;
        for id in &removed {
            self.keys.remove(id);
        }
        Ok(removed)
    }

    fn snapshot_json(&self) -> SnapshotJson {
        SnapshotJson {
            format_version: FORMAT_VERSION,
            active_key_id: self.active_key_id.clone(),
            keys: self
                .keys
                .iter()
                .map(|(id, material)| KeyRecordJson {
                    key_id: id.clone(),
                    key_hex: hex(&*material.key),
                    nonce_uses: material.nonce_uses,
                })
                .collect(),
        }
    }

    #[cfg(test)]
    pub(crate) fn provision_for_test(path: &Path, owner_uid: u32) -> Result<String, KeyringError> {
        Self::provision(path.to_path_buf(), owner_uid)
    }

    #[cfg(test)]
    pub(crate) fn open_for_test(path: &Path, owner_uid: u32) -> Result<Self, KeyringError> {
        Self::open(path.to_path_buf(), owner_uid)
    }

    #[cfg(test)]
    pub(crate) fn rotate_for_test(path: &Path, owner_uid: u32) -> Result<String, KeyringError> {
        Self::rotate(path, owner_uid)
    }
}

fn random_key_record() -> Result<KeyRecordJson, KeyringError> {
    let mut key = Zeroizing::new([0u8; KEY_BYTES]);
    aws_lc_rs::rand::fill(key.as_mut()).map_err(|_| KeyringError::KeyUnavailable)?;
    let id = key_id(&key);
    let key_hex = hex(&*key);
    Ok(KeyRecordJson {
        key_id: id,
        key_hex,
        nonce_uses: 0,
    })
}

fn key_id(key: &[u8; KEY_BYTES]) -> String {
    let mut hash = Sha256::new();
    hash.update(KEY_DOMAIN);
    hash.update(key);
    hex(&hash.finalize())
}

fn checksum(snapshot: &SnapshotJson) -> Result<String, KeyringError> {
    let mut bytes = serde_json::to_vec(snapshot).map_err(|_| KeyringError::Corrupt)?;
    let mut hash = Sha256::new();
    hash.update(FILE_DOMAIN);
    hash.update(&bytes);
    bytes.zeroize();
    Ok(hex(&hash.finalize()))
}

fn read_snapshot(path: &Path, owner_uid: u32) -> Result<SnapshotJson, KeyringError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options.open(path)?;
    validate_file(&file, owner_uid)?;
    let metadata = file.metadata()?;
    if metadata.len() > MAX_FILE_BYTES {
        return Err(KeyringError::Corrupt);
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes)?;
    let envelope: EnvelopeJson = match serde_json::from_slice(&bytes) {
        Ok(value) => value,
        Err(_) => {
            bytes.zeroize();
            return Err(KeyringError::Corrupt);
        }
    };
    bytes.zeroize();
    if envelope.format_version != FORMAT_VERSION
        || envelope.snapshot.format_version != FORMAT_VERSION
        || envelope.snapshot.keys.is_empty()
        || envelope.snapshot.keys.len() > MAX_KEYS
        || !envelope
            .snapshot
            .keys
            .iter()
            .any(|entry| entry.key_id == envelope.snapshot.active_key_id)
        || !constant_time_eq(&checksum(&envelope.snapshot)?, &envelope.checksum)
    {
        return Err(KeyringError::Corrupt);
    }
    Ok(envelope.snapshot)
}

fn write_snapshot(
    path: &Path,
    owner_uid: u32,
    snapshot: SnapshotJson,
    create_only: bool,
) -> Result<(), KeyringError> {
    let envelope = EnvelopeJson {
        format_version: FORMAT_VERSION,
        checksum: checksum(&snapshot)?,
        snapshot,
    };
    let mut bytes =
        Zeroizing::new(serde_json::to_vec(&envelope).map_err(|_| KeyringError::Corrupt)?);
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(KeyringError::Full);
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let (temporary, mut file) = create_temp(path, owner_uid)?;
    let result = (|| -> io::Result<()> {
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        if create_only {
            fs::hard_link(&temporary, path)?;
            fs::remove_file(&temporary)?;
        } else {
            fs::rename(&temporary, path)?;
        }
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    bytes.zeroize();
    if let Err(error) = result {
        let _ = fs::remove_file(&temporary);
        return Err(KeyringError::Io(error));
    }
    validate_file(&open_read(path)?, owner_uid)?;
    Ok(())
}

fn create_temp(path: &Path, owner_uid: u32) -> Result<(PathBuf, File), KeyringError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .unwrap_or_else(|| std::ffi::OsStr::new("keyring"))
        .to_string_lossy();
    for _ in 0..8 {
        let mut suffix = [0u8; 16];
        aws_lc_rs::rand::fill(&mut suffix).map_err(|_| KeyringError::KeyUnavailable)?;
        let temporary = parent.join(format!(".o1-token-keyring-{name}-{}.tmp", hex(&suffix)));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        match options.open(&temporary) {
            Ok(file) => {
                if let Err(error) = validate_file(&file, owner_uid) {
                    drop(file);
                    let _ = fs::remove_file(&temporary);
                    return Err(error);
                }
                return Ok((temporary, file));
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(KeyringError::Io(error)),
        }
    }
    Err(KeyringError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a unique O1 keyring temporary file",
    )))
}

/// Recover interrupted snapshot writes under the keyring's exclusive lock.
/// A crash during initial hard-link publication can leave the target and its
/// temporary name pointing to the same inode; removing the private temporary
/// link restores the required single-link target. Randomized temporary names
/// avoid stale PID/sequence collisions, and this target-specific prefix lets
/// open remove interrupted rename temporaries safely.
fn recover_stale_temps(path: &Path, owner_uid: u32) -> Result<(), KeyringError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .unwrap_or_else(|| std::ffi::OsStr::new("keyring"))
        .to_string_lossy();
    let prefix = format!(".o1-token-keyring-{name}-");
    let target = match fs::symlink_metadata(path) {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(KeyringError::Io(error)),
    };
    let mut removed_any = false;
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let entry_name = entry.file_name();
        let entry_name = entry_name.to_string_lossy();
        if !entry_name.starts_with(&prefix) || !entry_name.ends_with(".tmp") {
            continue;
        }
        let metadata = fs::symlink_metadata(entry.path())?;
        #[cfg(unix)]
        if !metadata.is_file() || metadata.uid() != owner_uid || metadata.mode() & 0o077 != 0 {
            return Err(KeyringError::Unsafe);
        }
        #[cfg(not(unix))]
        if !metadata.is_file() {
            return Err(KeyringError::Unsafe);
        }
        if let Some(target) = &target {
            #[cfg(unix)]
            let is_published_link =
                metadata.dev() == target.dev() && metadata.ino() == target.ino();
            #[cfg(not(unix))]
            let is_published_link = false;
            if is_published_link && metadata.nlink() != 2 {
                return Err(KeyringError::Unsafe);
            }
        }
        fs::remove_file(entry.path())?;
        removed_any = true;
    }
    if removed_any {
        File::open(parent)?.sync_all()?;
    }
    match open_read(path) {
        Ok(file) => validate_file(&file, owner_uid)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(KeyringError::Io(error)),
    }
    Ok(())
}

fn open_read(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    options.open(path)
}

fn validate_parent(path: &Path, owner_uid: u32) -> Result<(), KeyringError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let metadata = fs::symlink_metadata(parent)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(KeyringError::Unsafe);
    }
    #[cfg(unix)]
    if metadata.uid() != owner_uid || metadata.mode() & 0o077 != 0 {
        return Err(KeyringError::Unsafe);
    }
    Ok(())
}

fn validate_file(file: &File, owner_uid: u32) -> Result<(), KeyringError> {
    let metadata = file.metadata()?;
    #[cfg(unix)]
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
    {
        return Err(KeyringError::Unsafe);
    }
    #[cfg(not(unix))]
    let _ = (metadata, owner_uid);
    Ok(())
}

#[cfg(unix)]
fn open_lock(path: &Path, owner_uid: u32) -> Result<File, KeyringError> {
    let mut lock_path = path.as_os_str().to_os_string();
    lock_path.push(".lock");
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options.open(lock_path)?;
    validate_file(&file, owner_uid)?;
    // SAFETY: flock operates on the descriptor retained by this object.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(KeyringError::Io(io::Error::last_os_error()));
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_lock(_path: &Path, _owner_uid: u32) -> Result<File, KeyringError> {
    Err(KeyringError::Unsafe)
}

fn decode_key_hex(value: &str) -> Result<[u8; KEY_BYTES], KeyringError> {
    if value.len() != KEY_BYTES * 2 {
        return Err(KeyringError::Corrupt);
    }
    let mut out = [0; KEY_BYTES];
    for (index, pair) in value.as_bytes().windows(2).step_by(2).enumerate() {
        let hi = hex_nibble(pair[0]).ok_or(KeyringError::Corrupt)?;
        let lo = hex_nibble(pair[1]).ok_or(KeyringError::Corrupt)?;
        out[index] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex(value: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(value.len() * 2);
    for byte in value {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        _ => None,
    }
}

fn constant_time_eq(left: &str, right: &str) -> bool {
    left.len() == right.len()
        && left
            .bytes()
            .zip(right.bytes())
            .fold(0u8, |diff, (a, b)| diff | (a ^ b))
            == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_key_path() -> (PathBuf, PathBuf) {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("o1-keyring-{}-{nonce}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        (dir.clone(), dir.join("wrapping-keys.json"))
    }

    #[test]
    fn explicit_provision_open_and_rotation_keep_old_key_until_retired() {
        let (dir, path) = temp_key_path();
        let owner_uid = unsafe { libc::geteuid() };
        let initial = O1TokenKeyring::provision(path.clone(), owner_uid).unwrap();
        let opened = O1TokenKeyring::open(path.clone(), owner_uid).unwrap();
        assert_eq!(opened.active_key_id(), initial);
        assert!(matches!(
            O1TokenKeyring::provision(path.clone(), owner_uid),
            Err(KeyringError::AlreadyProvisioned)
        ));
        drop(opened);
        let rotated = O1TokenKeyring::rotate(&path, owner_uid).unwrap();
        assert_ne!(initial, rotated);
        let reopened = O1TokenKeyring::open(path.clone(), owner_uid).unwrap();
        assert_eq!(reopened.active_key_id(), rotated);
        assert!(reopened.key(&initial).is_ok());
        assert!(reopened.key(&rotated).is_ok());
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn explicit_provision_refuses_existing_keyring_and_open_refuses_missing() {
        let (dir, path) = temp_key_path();
        assert!(matches!(
            O1TokenKeyring::open(path.clone(), unsafe { libc::geteuid() }),
            Err(KeyringError::Io(_))
        ));
        O1TokenKeyring::provision(path.clone(), unsafe { libc::geteuid() }).unwrap();
        assert!(path.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn open_recovers_crash_between_keyring_link_and_temp_unlink() {
        let (dir, path) = temp_key_path();
        let owner_uid = unsafe { libc::geteuid() };
        let key_id = O1TokenKeyring::provision(path.clone(), owner_uid).unwrap();
        let prefix = format!(
            ".o1-token-keyring-{}-",
            path.file_name().unwrap().to_string_lossy()
        );
        let stale_temp = dir.join(format!("{prefix}deadbeef.tmp"));
        fs::hard_link(&path, &stale_temp).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().nlink(), 2);

        let opened = O1TokenKeyring::open(path.clone(), owner_uid).unwrap();
        assert_eq!(opened.active_key_id(), key_id);
        assert!(!stale_temp.exists());
        assert_eq!(fs::metadata(&path).unwrap().nlink(), 1);
        drop(opened);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn randomized_temp_names_ignore_stale_pid_sequence_names() {
        let (dir, path) = temp_key_path();
        let stale_temp = dir.join(format!(".o1-token-keyring-{}-0.tmp", std::process::id()));
        fs::write(&stale_temp, b"stale temporary file from an earlier version").unwrap();

        let owner_uid = unsafe { libc::geteuid() };
        O1TokenKeyring::provision(path.clone(), owner_uid).unwrap();
        assert!(stale_temp.exists());
        let opened = O1TokenKeyring::open(path.clone(), owner_uid).unwrap();
        let original_key_id = opened.active_key_id().to_owned();
        drop(opened);
        let interrupted_rotation_temp = dir.join(format!(
            ".o1-token-keyring-{}-deadbeef.tmp",
            path.file_name().unwrap().to_string_lossy()
        ));
        fs::write(&interrupted_rotation_temp, b"interrupted rotation snapshot").unwrap();
        fs::set_permissions(
            &interrupted_rotation_temp,
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let rotated_key_id = O1TokenKeyring::rotate(&path, owner_uid).unwrap();
        assert_ne!(rotated_key_id, original_key_id);
        assert!(!interrupted_rotation_temp.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn keyring_rejects_private_material_permissions_and_hard_links() {
        let (dir, path) = temp_key_path();
        let owner_uid = unsafe { libc::geteuid() };
        O1TokenKeyring::provision(path.clone(), owner_uid).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(matches!(
            O1TokenKeyring::open(path.clone(), owner_uid),
            Err(KeyringError::Unsafe)
        ));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let hard_link = dir.join("link.json");
        fs::hard_link(&path, &hard_link).unwrap();
        assert!(matches!(
            O1TokenKeyring::open(path.clone(), owner_uid),
            Err(KeyringError::Unsafe)
        ));
        fs::remove_dir_all(dir).unwrap();
    }
}
