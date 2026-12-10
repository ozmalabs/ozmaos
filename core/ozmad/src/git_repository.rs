//! Bounded interoperability with a standard local Git repository.
//!
//! This adapter reads and writes content-addressed loose objects and direct
//! refs in an existing `.git` directory. Reads fall back to `packed-refs`.
//! Ref updates use Git's `<ref>.lock` publication convention with a local
//! compare-and-swap check. The repository directory is a trusted local input;
//! this adapter does not provide repository authorization, worktree handling,
//! reflogs, multi-process fencing, or an object/ref transaction.

use crate::git_graph::{GitGraphError, GitObjectFormat, GitObjectKind};
use crate::git_loose_object::{GitLooseObject, GitLooseObjectStore, GitPackIngestError};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

const MAX_PACKED_REFS_BYTES: u64 = 4 * 1024 * 1024;
const MAX_REF_BYTES: u64 = 128;

/// A standard Git repository's object database and direct refs.
pub struct GitRepositoryStore {
    git_dir: PathBuf,
    format: GitObjectFormat,
    objects: GitLooseObjectStore,
}

impl GitRepositoryStore {
    /// Open a trusted `.git` directory using the caller-pinned object format.
    /// The format must match `extensions.objectFormat` if the repository
    /// config declares one.
    pub fn open(git_dir: impl AsRef<Path>, format: GitObjectFormat) -> Result<Self, GitGraphError> {
        let git_dir = git_dir.as_ref().to_path_buf();
        let metadata = fs::symlink_metadata(&git_dir)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(GitGraphError::InvalidObject);
        }
        validate_repository_format(&git_dir, format)?;
        let objects = GitLooseObjectStore::new(git_dir.join("objects"), format)?;
        Ok(Self {
            git_dir,
            format,
            objects,
        })
    }

    pub fn read_object(&self, oid: &str) -> Result<GitLooseObject, GitGraphError> {
        self.objects.read(oid)
    }

    pub fn write_object(
        &self,
        kind: GitObjectKind,
        payload: &[u8],
    ) -> Result<String, GitGraphError> {
        self.objects.write(kind, payload)
    }

    pub fn ingest_pack(&self, pack: &[u8]) -> Result<Vec<String>, GitPackIngestError> {
        self.objects.ingest_pack(pack)
    }

    /// Resolve a direct ref, preferring a loose ref over `packed-refs`.
    /// Symbolic refs are not followed by this object-graph API.
    pub fn resolve_ref(&self, name: &str) -> Result<String, GitGraphError> {
        validate_ref_name(name)?;
        let path = self.ref_path(name)?;
        match read_loose_ref(&path, self.format) {
            Ok(Some(oid)) => Ok(oid),
            Ok(None) => read_packed_ref(&self.git_dir.join("packed-refs"), name, self.format)?
                .ok_or(GitGraphError::MissingObject),
            Err(error) => Err(error),
        }
    }

    /// Atomically create or compare-and-swap a direct ref using Git's
    /// `<ref>.lock` protocol. `expected=None` means the ref must not exist.
    /// A packed ref may be shadowed by the resulting loose ref, as Git does.
    pub fn update_ref(
        &self,
        name: &str,
        expected: Option<&str>,
        target: &str,
    ) -> Result<(), GitGraphError> {
        validate_ref_name(name)?;
        validate_oid(target, self.format)?;
        if let Some(expected) = expected {
            validate_oid(expected, self.format)?;
        }

        let (object_prefix, object_suffix) = target.split_at(2);
        let object_path = self
            .git_dir
            .join("objects")
            .join(object_prefix)
            .join(object_suffix);
        match fs::symlink_metadata(object_path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(GitGraphError::MissingObject)
            }
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
        let target_object = self.objects.read(target)?;
        if name.starts_with("refs/heads/") && target_object.kind != GitObjectKind::Commit {
            return Err(GitGraphError::InvalidObject);
        }

        let path = self.ref_path(name)?;
        let parent = path.parent().ok_or(GitGraphError::InvalidRef)?;
        ensure_ref_parent(&self.git_dir, parent)?;
        let file_name = path
            .file_name()
            .and_then(|part| part.to_str())
            .ok_or(GitGraphError::InvalidRef)?;
        let lock_path = parent.join(format!("{file_name}.lock"));
        let mut lock = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&lock_path)
            .map_err(|error| {
                if error.kind() == io::ErrorKind::AlreadyExists {
                    GitGraphError::StoreLocked
                } else {
                    error.into()
                }
            })?;

        let result = (|| {
            let current = match read_loose_ref(&path, self.format)? {
                Some(value) => Some(value),
                None => read_packed_ref(&self.git_dir.join("packed-refs"), name, self.format)?,
            };
            if current.as_deref() != expected {
                return Err(GitGraphError::RefConflict { current });
            }
            lock.write_all(target.as_bytes())?;
            lock.write_all(b"\n")?;
            lock.sync_all()?;
            drop(lock);
            fs::rename(&lock_path, &path)?;
            File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&lock_path);
        }
        result
    }

    fn ref_path(&self, name: &str) -> Result<PathBuf, GitGraphError> {
        validate_ref_name(name)?;
        let mut path = self.git_dir.clone();
        for component in Path::new(name).components() {
            match component {
                Component::Normal(part) => path.push(part),
                _ => return Err(GitGraphError::InvalidRef),
            }
        }
        Ok(path)
    }
}

fn validate_repository_format(
    git_dir: &Path,
    format: GitObjectFormat,
) -> Result<(), GitGraphError> {
    let config = git_dir.join("config");
    let metadata = match fs::symlink_metadata(&config) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 1024 * 1024 {
        return Err(GitGraphError::InvalidObject);
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let mut text = String::new();
    options
        .open(config)?
        .take(1024 * 1024 + 1)
        .read_to_string(&mut text)?;
    if text.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("objectFormat")
            && trimmed.split_once('=').is_some_and(|(_, value)| {
                let expected = match format {
                    GitObjectFormat::Sha1 => "sha1",
                    GitObjectFormat::Sha256 => "sha256",
                };
                value.trim() != expected
            })
    }) {
        return Err(GitGraphError::InvalidObject);
    }
    Ok(())
}

fn validate_ref_name(name: &str) -> Result<(), GitGraphError> {
    if !name.starts_with("refs/")
        || name.len() > 1024
        || name.ends_with('/')
        || name.ends_with('.')
        || name == "@"
        || name.contains("..")
        || name.contains("@{")
        || name.bytes().any(|byte| {
            byte <= 0x20
                || byte == 0x7f
                || matches!(byte, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
        })
        || name
            .split('/')
            .any(|part| part.is_empty() || part.starts_with('.') || part.ends_with(".lock"))
    {
        return Err(GitGraphError::InvalidRef);
    }
    Ok(())
}

fn validate_oid(oid: &str, format: GitObjectFormat) -> Result<(), GitGraphError> {
    let length = match format {
        GitObjectFormat::Sha1 => 40,
        GitObjectFormat::Sha256 => 64,
    };
    if oid.len() != length || !oid.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(GitGraphError::InvalidObject);
    }
    Ok(())
}

fn read_loose_ref(path: &Path, format: GitObjectFormat) -> Result<Option<String>, GitGraphError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > MAX_REF_BYTES {
        return Err(GitGraphError::InvalidRef);
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    options
        .open(path)?
        .take(MAX_REF_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_REF_BYTES {
        return Err(GitGraphError::InvalidRef);
    }
    let line = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let value = std::str::from_utf8(line).map_err(|_| GitGraphError::InvalidRef)?;
    validate_oid(value, format)?;
    Ok(Some(value.to_ascii_lowercase()))
}

fn read_packed_ref(
    path: &Path,
    requested: &str,
    format: GitObjectFormat,
) -> Result<Option<String>, GitGraphError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > MAX_PACKED_REFS_BYTES
    {
        return Err(GitGraphError::InvalidRef);
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    options
        .open(path)?
        .take(MAX_PACKED_REFS_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_PACKED_REFS_BYTES {
        return Err(GitGraphError::InvalidRef);
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| GitGraphError::InvalidRef)?;
    let mut refs = BTreeMap::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(peeled) = line.strip_prefix('^') {
            validate_oid(peeled, format)?;
            continue;
        }
        let (oid, name) = line.split_once(' ').ok_or(GitGraphError::InvalidRef)?;
        validate_oid(oid, format)?;
        validate_ref_name(name)?;
        if refs.insert(name, oid.to_ascii_lowercase()).is_some() {
            return Err(GitGraphError::InvalidRef);
        }
    }
    Ok(refs.remove(requested))
}

fn ensure_ref_parent(git_dir: &Path, parent: &Path) -> Result<(), GitGraphError> {
    let refs_root = git_dir.join("refs");
    let relative = parent
        .strip_prefix(&refs_root)
        .map_err(|_| GitGraphError::InvalidRef)?;
    let mut current = refs_root;
    for component in relative.components() {
        let Component::Normal(part) = component else {
            return Err(GitGraphError::InvalidRef);
        };
        current.push(part);
        match fs::create_dir(&current) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        let metadata = fs::symlink_metadata(&current)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(GitGraphError::InvalidRef);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn temp_dir() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "ozma-git-repository-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn git(repo: &Path, args: &[&str]) -> Option<Vec<u8>> {
        let output = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args)
            .output()
            .ok()?;
        output.status.success().then_some(output.stdout)
    }

    fn repo(format: GitObjectFormat) -> Option<(PathBuf, GitRepositoryStore)> {
        if Command::new("git").arg("--version").output().is_err() {
            return None;
        }
        let root = temp_dir();
        let mut command = Command::new("git");
        command.args(["init", "--quiet"]);
        if format == GitObjectFormat::Sha256 {
            command.arg("--object-format=sha256");
        }
        if !command.arg(&root).status().ok()?.success() {
            fs::remove_dir_all(&root).ok()?;
            return None;
        }
        let git_dir = root.join(".git");
        let store = GitRepositoryStore::open(&git_dir, format).unwrap();
        Some((root, store))
    }

    fn commit(store: &GitRepositoryStore, message: &str) -> String {
        let tree = store.write_object(GitObjectKind::Tree, b"").unwrap();
        let payload = format!(
            "tree {tree}\nauthor Ozma Test <ozma@example.invalid> 1 +0000\ncommitter Ozma Test <ozma@example.invalid> 1 +0000\n\n{message}\n"
        );
        store
            .write_object(GitObjectKind::Commit, payload.as_bytes())
            .unwrap()
    }

    #[test]
    fn direct_ref_updates_compare_and_swap_and_interoperate_with_git() {
        let Some((root, store)) = repo(GitObjectFormat::Sha1) else {
            return;
        };
        let first = commit(&store, "first");
        let second = commit(&store, "second");
        assert!(git(&root, &["update-ref", "refs/heads/from-git", &first]).is_some());
        assert_eq!(store.resolve_ref("refs/heads/from-git").unwrap(), first);
        assert_eq!(
            store.resolve_ref("refs/heads/main"),
            Err(GitGraphError::MissingObject)
        );
        store.update_ref("refs/heads/main", None, &first).unwrap();
        assert_eq!(store.resolve_ref("refs/heads/main").unwrap(), first);
        assert_eq!(
            git(&root, &["rev-parse", "refs/heads/main"]).unwrap(),
            format!("{first}\n").as_bytes()
        );

        store
            .update_ref("refs/heads/main", Some(&first), &second)
            .unwrap();
        assert_eq!(store.resolve_ref("refs/heads/main").unwrap(), second);
        assert_eq!(
            git(&root, &["rev-parse", "refs/heads/main"]).unwrap(),
            format!("{second}\n").as_bytes()
        );
        assert!(matches!(
            store.update_ref("refs/heads/main", Some(&first), &first),
            Err(GitGraphError::RefConflict { current: Some(current) }) if current == second
        ));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn sha256_direct_refs_interoperate_when_supported() {
        let Some((root, store)) = repo(GitObjectFormat::Sha256) else {
            return;
        };
        let commit = commit(&store, "sha256");
        assert_eq!(commit.len(), 64);
        store
            .update_ref("refs/heads/main", None, &commit)
            .unwrap();
        assert_eq!(store.resolve_ref("refs/heads/main").unwrap(), commit);
        assert_eq!(
            git(&root, &["rev-parse", "refs/heads/main"]).unwrap(),
            format!("{commit}\n").as_bytes()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn packed_ref_reads_and_loose_override_interoperate_with_git() {
        let Some((root, store)) = repo(GitObjectFormat::Sha1) else {
            return;
        };
        let first = commit(&store, "packed");
        let second = commit(&store, "override");
        store
            .update_ref("refs/heads/release", None, &first)
            .unwrap();
        assert!(git(&root, &["pack-refs", "--all", "--prune"]).is_some());
        assert_eq!(store.resolve_ref("refs/heads/release").unwrap(), first);
        store
            .update_ref("refs/heads/release", Some(&first), &second)
            .unwrap();
        assert_eq!(store.resolve_ref("refs/heads/release").unwrap(), second);
        assert_eq!(
            git(&root, &["rev-parse", "refs/heads/release"]).unwrap(),
            format!("{second}\n").as_bytes()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ref_updates_reject_missing_objects_symlinks_and_bad_names() {
        let Some((root, store)) = repo(GitObjectFormat::Sha1) else {
            return;
        };
        assert_eq!(
            store.update_ref("refs/heads/main", None, &"a".repeat(40)),
            Err(GitGraphError::MissingObject)
        );
        let first = commit(&store, "valid");
        assert_eq!(
            store.update_ref("refs/heads/../escape", None, &first),
            Err(GitGraphError::InvalidRef)
        );
        let outside = root.join("outside");
        fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join(".git/refs/heads/alias")).unwrap();
        assert_eq!(
            store.update_ref("refs/heads/alias/main", None, &first),
            Err(GitGraphError::InvalidRef)
        );
        fs::remove_dir_all(root).unwrap();
    }
}
