//! Bounded Git loose-object storage and pack ingestion for SHA-1/SHA-256 IDs.
//!
//! Loose objects are read and written under a caller-selected object directory.
//! Pack ingestion first delegates to the bounded parser, then installs each
//! verified object atomically. On an ordinary later write error it removes
//! objects newly installed by this call where possible. Process interruption
//! can still leave unreachable content-addressed objects; ingestion does not
//! update refs or provide repository-level authorization or transactions.

use crate::git_graph::{compute_git_object_id, GitGraphError, GitObjectFormat, GitObjectKind};
use crate::git_pack::{parse_git_pack_with_external_bases, GitPackObject};
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

const MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
const MAX_COMPRESSED_BYTES: u64 = (MAX_PAYLOAD_BYTES as u64) + 64 * 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitLooseObject {
    pub kind: GitObjectKind,
    pub payload: Vec<u8>,
}

/// Pack-ingestion failure. After an ordinary write error the ingester attempts
/// to remove objects created by this call. `unconfirmed_object_ids` lists
/// objects that could not be confirmed removed after unlink/sync failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitPackIngestError {
    InvalidPack(GitGraphError),
    PartialWrite {
        unconfirmed_object_ids: Vec<String>,
        failed_object_id: String,
        source: GitGraphError,
    },
}

/// A local object-directory helper bound to one Git object hash format.
/// The directory must be trusted and must not be concurrently replaced by an
/// untrusted writer.
pub struct GitLooseObjectStore {
    object_dir: PathBuf,
    format: GitObjectFormat,
    writer_lock: File,
    local_lock: Mutex<()>,
}

struct ObjectWriteLock<'a> {
    _local: MutexGuard<'a, ()>,
    fd: i32,
}

impl Drop for ObjectWriteLock<'_> {
    fn drop(&mut self) {
        // SAFETY: fd is held by GitLooseObjectStore for this guard's lifetime.
        unsafe { libc::flock(self.fd, libc::LOCK_UN) };
    }
}

impl GitLooseObjectStore {
    pub fn new(object_dir: impl AsRef<Path>, format: GitObjectFormat) -> io::Result<Self> {
        let object_dir = object_dir.as_ref().to_path_buf();
        fs::create_dir_all(&object_dir)?;
        let writer_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(object_dir.join("ozma-writer.lock"))?;
        Ok(Self {
            object_dir,
            format,
            writer_lock,
            local_lock: Mutex::new(()),
        })
    }

    fn lock_writer(&self) -> io::Result<ObjectWriteLock<'_>> {
        let local = self
            .local_lock
            .lock()
            .map_err(|_| io::Error::other("object writer lock poisoned"))?;
        // SAFETY: writer_lock is a live descriptor. flock takes no pointers.
        if unsafe { libc::flock(self.writer_lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(ObjectWriteLock {
            _local: local,
            fd: self.writer_lock.as_raw_fd(),
        })
    }

    /// Hash, frame, zlib-compress, and atomically install a loose object.
    /// Existing content at the same object ID is decoded and compared before
    /// being accepted as an idempotent write.
    pub fn write(&self, kind: GitObjectKind, payload: &[u8]) -> Result<String, GitGraphError> {
        let _guard = self.lock_writer()?;
        self.write_unlocked(kind, payload)
    }

    fn write_unlocked(&self, kind: GitObjectKind, payload: &[u8]) -> Result<String, GitGraphError> {
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(GitGraphError::PayloadTooLarge);
        }
        let oid = compute_git_object_id(kind, self.format, payload)?;
        let framed = frame(kind, payload);
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&framed)?;
        let compressed = encoder.finish()?;
        if compressed.len() as u64 > MAX_COMPRESSED_BYTES {
            return Err(GitGraphError::PayloadTooLarge);
        }

        let target = self.object_path(&oid)?;
        let parent = target.parent().ok_or(GitGraphError::InvalidObject)?;
        fs::create_dir_all(parent)?;
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = parent.join(format!(".ozma-{}-{sequence}.tmp", std::process::id()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        let install_result = (|| -> io::Result<()> {
            file.write_all(&compressed)?;
            file.sync_all()?;
            drop(file);
            match fs::hard_link(&temporary, &target) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    let existing = self.read(&oid).map_err(graph_error_to_io)?;
                    if existing.kind != kind || existing.payload != payload {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "existing Git object does not match its object ID",
                        ));
                    }
                }
                Err(error) => return Err(error),
            }
            fs::remove_file(&temporary)?;
            File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if install_result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        install_result.map_err(GitGraphError::from)?;
        Ok(oid)
    }

    /// Parse and verify the complete pack and preflight existing object IDs
    /// before installing any object. Each decoded object is written using the
    /// atomic loose-object publisher. On an ordinary later error, newly
    /// published objects are removed where possible. This is not a transaction:
    /// process interruption may leave unreachable content-addressed objects,
    /// and refs are not updated.
    pub fn ingest_pack(&self, pack: &[u8]) -> Result<Vec<String>, GitPackIngestError> {
        self.ingest_pack_with_writer(pack, |store, object| store.write_pack_object(object))
    }

    pub(crate) fn ingest_pack_with_writer<F>(
        &self,
        pack: &[u8],
        mut write_object: F,
    ) -> Result<Vec<String>, GitPackIngestError>
    where
        F: FnMut(&Self, &GitPackObject) -> Result<(), GitGraphError>,
    {
        let _guard = self
            .lock_writer()
            .map_err(|error| GitPackIngestError::InvalidPack(error.into()))?;
        let (objects, _) = parse_git_pack_with_external_bases(pack, self.format, |object_id| {
            let path = self.object_path(object_id)?;
            match fs::symlink_metadata(path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error.into()),
                Ok(_) => self
                    .read(object_id)
                    .map(|object| Some((object.kind, object.payload))),
            }
        })
        .map_err(GitPackIngestError::InvalidPack)?;
        // Validate all pre-existing targets before publishing any new object.
        // This catches corrupt collisions without creating a partial prefix.
        let mut existed = Vec::with_capacity(objects.len());
        for object in &objects {
            let path = self
                .object_path(&object.object_id)
                .map_err(GitPackIngestError::InvalidPack)?;
            match fs::symlink_metadata(&path) {
                Ok(_) => {
                    let existing = self
                        .read(&object.object_id)
                        .map_err(GitPackIngestError::InvalidPack)?;
                    if existing.kind != object.kind || existing.payload != object.payload {
                        return Err(GitPackIngestError::InvalidPack(
                            GitGraphError::DigestMismatch,
                        ));
                    }
                    existed.push(true);
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => existed.push(false),
                Err(error) => return Err(GitPackIngestError::InvalidPack(error.into())),
            }
        }
        let all_object_ids: Vec<String> = objects
            .iter()
            .map(|object| object.object_id.clone())
            .collect();
        let mut installed_by_call = Vec::with_capacity(objects.len());
        for (object, existed_before) in objects.into_iter().zip(existed) {
            if let Err(source) = write_object(self, &object) {
                let unconfirmed_object_ids = self.rollback_new_objects(&installed_by_call);
                return Err(GitPackIngestError::PartialWrite {
                    unconfirmed_object_ids,
                    failed_object_id: object.object_id,
                    source,
                });
            }
            if !existed_before {
                installed_by_call.push(object.object_id);
            }
        }
        Ok(all_object_ids)
    }

    fn rollback_new_objects(&self, object_ids: &[String]) -> Vec<String> {
        let mut remaining = Vec::new();
        for object_id in object_ids.iter().rev() {
            let Ok(path) = self.object_path(object_id) else {
                remaining.push(object_id.clone());
                continue;
            };
            let Some(parent) = path.parent() else {
                remaining.push(object_id.clone());
                continue;
            };
            match fs::remove_file(&path) {
                Ok(()) => {
                    if File::open(parent)
                        .and_then(|directory| directory.sync_all())
                        .is_err()
                    {
                        remaining.push(object_id.clone());
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => remaining.push(object_id.clone()),
            }
        }
        remaining.reverse();
        remaining
    }

    pub(crate) fn write_pack_object(&self, object: &GitPackObject) -> Result<(), GitGraphError> {
        let written = self.write_unlocked(object.kind, &object.payload)?;
        if written != object.object_id {
            return Err(GitGraphError::DigestMismatch);
        }
        Ok(())
    }

    /// Read, decompress, parse canonical header framing, and verify the
    /// content hash of a loose object.
    pub fn read(&self, oid: &str) -> Result<GitLooseObject, GitGraphError> {
        let path = self.object_path(oid)?;
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err(GitGraphError::InvalidObject);
        }
        if metadata.len() > MAX_COMPRESSED_BYTES {
            return Err(GitGraphError::PayloadTooLarge);
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let file = options.open(&path)?;
        let mut compressed = Vec::with_capacity(metadata.len() as usize);
        file.take(MAX_COMPRESSED_BYTES + 1)
            .read_to_end(&mut compressed)?;
        if compressed.len() as u64 > MAX_COMPRESSED_BYTES {
            return Err(GitGraphError::PayloadTooLarge);
        }

        let mut decoder = ZlibDecoder::new(compressed.as_slice());
        let mut framed = Vec::new();
        (&mut decoder)
            .take((MAX_PAYLOAD_BYTES + 64) as u64)
            .read_to_end(&mut framed)?;
        if framed.len() > MAX_PAYLOAD_BYTES + 63 || decoder.total_in() != compressed.len() as u64 {
            return Err(GitGraphError::InvalidObject);
        }
        let nul = framed
            .iter()
            .position(|byte| *byte == 0)
            .ok_or(GitGraphError::InvalidObject)?;
        let (kind, declared_len) = parse_header(&framed[..nul])?;
        let payload = &framed[nul + 1..];
        if declared_len != payload.len() || payload.len() > MAX_PAYLOAD_BYTES {
            return Err(GitGraphError::InvalidObject);
        }
        let actual = compute_git_object_id(kind, self.format, payload)?;
        if !actual.eq_ignore_ascii_case(oid) {
            return Err(GitGraphError::DigestMismatch);
        }
        Ok(GitLooseObject {
            kind,
            payload: payload.to_vec(),
        })
    }

    fn object_path(&self, oid: &str) -> Result<PathBuf, GitGraphError> {
        let expected_len = match self.format {
            GitObjectFormat::Sha1 => 40,
            GitObjectFormat::Sha256 => 64,
        };
        if oid.len() != expected_len || !oid.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(GitGraphError::InvalidObject);
        }
        let normalized = oid.to_ascii_lowercase();
        Ok(self
            .object_dir
            .join(&normalized[..2])
            .join(&normalized[2..]))
    }
}

fn frame(kind: GitObjectKind, payload: &[u8]) -> Vec<u8> {
    let kind = match kind {
        GitObjectKind::Blob => "blob",
        GitObjectKind::Tree => "tree",
        GitObjectKind::Commit => "commit",
        GitObjectKind::Tag => "tag",
    };
    let header = format!("{kind} {}\0", payload.len());
    let mut framed = Vec::with_capacity(header.len() + payload.len());
    framed.extend_from_slice(header.as_bytes());
    framed.extend_from_slice(payload);
    framed
}

fn parse_header(header: &[u8]) -> Result<(GitObjectKind, usize), GitGraphError> {
    let split = header
        .iter()
        .position(|byte| *byte == b' ')
        .ok_or(GitGraphError::InvalidObject)?;
    let kind = match &header[..split] {
        b"blob" => GitObjectKind::Blob,
        b"tree" => GitObjectKind::Tree,
        b"commit" => GitObjectKind::Commit,
        b"tag" => GitObjectKind::Tag,
        _ => return Err(GitGraphError::InvalidObject),
    };
    let digits = &header[split + 1..];
    if digits.is_empty()
        || (digits.len() > 1 && digits[0] == b'0')
        || !digits.iter().all(u8::is_ascii_digit)
    {
        return Err(GitGraphError::InvalidObject);
    }
    let text = std::str::from_utf8(digits).map_err(|_| GitGraphError::InvalidObject)?;
    let length = text
        .parse::<usize>()
        .map_err(|_| GitGraphError::InvalidObject)?;
    if length > MAX_PAYLOAD_BYTES {
        return Err(GitGraphError::PayloadTooLarge);
    }
    Ok((kind, length))
}

fn graph_error_to_io(error: GitGraphError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{error:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(name: &str) -> PathBuf {
        let sequence = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ozma-git-loose-{name}-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn git(repo: &Path, args: &[&str], input: &[u8]) -> Option<Vec<u8>> {
        let mut child = match Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
            Err(error) => panic!("failed to launch git: {error}"),
        };
        child.stdin.take().unwrap().write_all(input).unwrap();
        let output = child.wait_with_output().unwrap();
        output.status.success().then_some(output.stdout)
    }

    #[test]
    fn loose_objects_interoperate_with_git_sha1_and_sha256_when_supported() {
        let base = temp_dir("interop");
        let payload = b"ozma loose object interoperability\n";
        let git_available = Command::new("git").arg("--version").output().is_ok();
        if !git_available {
            fs::remove_dir_all(base).unwrap();
            return;
        }

        for (format_name, format, oid_len) in [
            ("sha1", GitObjectFormat::Sha1, 40),
            ("sha256", GitObjectFormat::Sha256, 64),
        ] {
            let repo = base.join(format_name);
            fs::create_dir_all(&repo).unwrap();
            let mut init = Command::new("git");
            init.args(["init", "--quiet"]);
            if format == GitObjectFormat::Sha256 {
                init.arg("--object-format=sha256");
            }
            let result = init.arg(&repo).output().unwrap();
            if !result.status.success() {
                if format == GitObjectFormat::Sha256 {
                    continue;
                }
                panic!("git init failed for SHA-1 repository");
            }
            let objects = repo.join(".git/objects");
            let store = GitLooseObjectStore::new(&objects, format).unwrap();
            let expected = git(&repo, &["hash-object", "-w", "--stdin"], payload);
            let Some(expected) = expected else {
                if format == GitObjectFormat::Sha256 {
                    continue;
                }
                panic!("git hash-object failed for SHA-1");
            };
            let expected = String::from_utf8(expected).unwrap().trim().to_owned();
            assert_eq!(expected.len(), oid_len);
            let read = store.read(&expected).unwrap();
            assert_eq!(read.kind, GitObjectKind::Blob);
            assert_eq!(read.payload, payload);

            let written = store.write(GitObjectKind::Blob, payload).unwrap();
            assert_eq!(written, expected);
            let cat = git(&repo, &["cat-file", "blob", &written], b"").unwrap();
            assert_eq!(cat, payload);

            let locally_written = b"written by the Ozma loose-object helper\n";
            let local_oid = store.write(GitObjectKind::Blob, locally_written).unwrap();
            let cat = git(&repo, &["cat-file", "blob", &local_oid], b"").unwrap();
            assert_eq!(cat, locally_written);
        }
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn loose_object_reader_rejects_bad_id_and_writer_bounds_payload() {
        let root = temp_dir("bounds");
        let store = GitLooseObjectStore::new(root.join("objects"), GitObjectFormat::Sha1).unwrap();
        assert_eq!(
            store.read("../bad").unwrap_err(),
            GitGraphError::InvalidObject
        );
        let too_large = vec![0; MAX_PAYLOAD_BYTES + 1];
        assert_eq!(
            store.write(GitObjectKind::Blob, &too_large).unwrap_err(),
            GitGraphError::PayloadTooLarge
        );
        fs::remove_dir_all(root).unwrap();
    }
}
