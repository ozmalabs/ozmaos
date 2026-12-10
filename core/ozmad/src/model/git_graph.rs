//! Bounded, provider-independent Git graph and guarded-ref model.
//!
//! This validates relationships and ref-update semantics only. It does not
//! parse Git packfiles, hash object payloads, authenticate callers, or provide
//! durable receipts. Object IDs are validated identifiers supplied by a
//! separate Git implementation.

use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_OBJECTS: usize = 16_384;
const MAX_REFS: usize = 4_096;
const MAX_RECEIPTS: usize = 4_096;
const MAX_TREE_ENTRIES: usize = 8_192;
const MAX_COMMIT_PARENTS: usize = 128;
const MAX_TREE_NAME_BYTES: usize = 255;
const MAX_TREE_DEPTH: usize = 128;
const MAX_MERGE_RECEIPTS: usize = 1_024;
const MAX_MERGE_PATHS: usize = 8_192;
const MAX_GIT_OBJECT_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
const MAX_STATE_BYTES: u64 = 32 * 1024 * 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitGraphError {
    InvalidObject,
    InvalidTree,
    InvalidRef,
    ObjectConflict,
    MissingObject,
    RefConflict { current: Option<String> },
    RequestConflict,
    Capacity,
    Io(String),
    CorruptState,
    StoreLocked,
    DiffLimitExceeded { limit: usize },
    TreeDepthExceeded { limit: usize },
    MergeLimitExceeded { limit: usize },
    PayloadTooLarge,
    DigestMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitObjectKind {
    Blob,
    Tree,
    Commit,
    Tag,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitObjectFormat {
    Sha1,
    Sha256,
}

/// Compute the Git object ID over canonical header framing and an already
/// decoded payload. This does not parse loose-object compression or packfiles.
pub fn compute_git_object_id(
    kind: GitObjectKind,
    format: GitObjectFormat,
    payload: &[u8],
) -> Result<String, GitGraphError> {
    if payload.len() > MAX_GIT_OBJECT_PAYLOAD_BYTES {
        return Err(GitGraphError::PayloadTooLarge);
    }
    let kind = match kind {
        GitObjectKind::Blob => "blob",
        GitObjectKind::Tree => "tree",
        GitObjectKind::Commit => "commit",
        GitObjectKind::Tag => "tag",
    };
    let header = format!("{kind} {}\0", payload.len());
    let mut bytes = Vec::with_capacity(header.len() + payload.len());
    bytes.extend_from_slice(header.as_bytes());
    bytes.extend_from_slice(payload);
    let digest = match format {
        GitObjectFormat::Sha1 => format!("{:x}", Sha1::digest(&bytes)),
        GitObjectFormat::Sha256 => format!("{:x}", Sha256::digest(&bytes)),
    };
    Ok(digest)
}

/// Verify decoded object payload bytes against a 40-hex SHA-1 or 64-hex
/// SHA-256 Git object ID using kind, decimal byte length, NUL, and payload.
pub fn verify_git_object_payload(
    expected_object_id: &str,
    kind: GitObjectKind,
    payload: &[u8],
) -> Result<(), GitGraphError> {
    let format = match expected_object_id.len() {
        40 => GitObjectFormat::Sha1,
        64 => GitObjectFormat::Sha256,
        _ => return Err(GitGraphError::InvalidObject),
    };
    if !valid_oid(expected_object_id) {
        return Err(GitGraphError::InvalidObject);
    }
    let actual = compute_git_object_id(kind, format, payload)?;
    if actual.eq_ignore_ascii_case(expected_object_id) {
        Ok(())
    } else {
        Err(GitGraphError::DigestMismatch)
    }
}

impl From<io::Error> for GitGraphError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreeEntry {
    /// Raw Git tree entry name bytes; slash and NUL are forbidden.
    pub name: Vec<u8>,
    pub mode: u32,
    pub object_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum GitObject {
    Blob {
        object_id: String,
    },
    Tree {
        object_id: String,
        entries: Vec<TreeEntry>,
    },
    Commit {
        object_id: String,
        tree: String,
        parents: Vec<String>,
    },
    Tag {
        object_id: String,
        target: String,
    },
}

impl GitObject {
    pub fn object_id(&self) -> &str {
        match self {
            Self::Blob { object_id }
            | Self::Tree { object_id, .. }
            | Self::Commit { object_id, .. }
            | Self::Tag { object_id, .. } => object_id,
        }
    }
    fn edges(&self) -> Vec<&str> {
        match self {
            Self::Blob { .. } => Vec::new(),
            Self::Tree { entries, .. } => entries.iter().map(|e| e.object_id.as_str()).collect(),
            Self::Commit { tree, parents, .. } => std::iter::once(tree.as_str())
                .chain(parents.iter().map(String::as_str))
                .collect(),
            Self::Tag { target, .. } => vec![target.as_str()],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RefReceipt {
    name: String,
    expected: Option<String>,
    target: String,
}

/// In-memory graph index. It retains objects and refs independently of any
/// worktree; callers must pin the resolved commit for a single evaluation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitGraphModel {
    objects: BTreeMap<String, GitObject>,
    refs: BTreeMap<String, String>,
    receipts: BTreeMap<String, RefReceipt>,
    #[serde(default)]
    merge_receipts: BTreeMap<String, MergePreviewReceipt>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeChangeKind {
    Added,
    Removed,
    Changed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeChange {
    /// Relative path encoded as raw Git name bytes separated by slash bytes.
    pub path: Vec<u8>,
    pub kind: TreeChangeKind,
    pub old_object_id: Option<String>,
    pub new_object_id: Option<String>,
    pub old_mode: Option<u32>,
    pub new_mode: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeDisposition {
    OursOnly,
    TheirsOnly,
    Converged,
    Conflict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergePathReceipt {
    pub path: Vec<u8>,
    pub base: Option<MergeObjectRef>,
    pub ours: Option<MergeObjectRef>,
    pub theirs: Option<MergeObjectRef>,
    pub base_directory: Option<String>,
    pub ours_directory: Option<String>,
    pub theirs_directory: Option<String>,
    pub disposition: MergeDisposition,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeObjectRef {
    pub object_id: String,
    pub mode: u32,
}

/// Durable evidence of a merge preview. It records candidate state only; it
/// never publishes a ref or modifies any object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergePreviewReceipt {
    pub request_id: String,
    pub max_paths: usize,
    pub base_commit: String,
    pub ours_commit: String,
    pub theirs_commit: String,
    pub paths: Vec<MergePathReceipt>,
}

#[derive(Debug, Default)]
struct FlattenedTree {
    leaves: BTreeMap<Vec<u8>, MergeObjectRef>,
    directories: BTreeMap<Vec<u8>, String>,
}

#[derive(Debug)]
struct DiffNode {
    path: Vec<u8>,
    depth: usize,
    old: Option<(String, u32)>,
    new: Option<(String, u32)>,
}

/// Single-writer local persistence for the bounded graph index and refs.
/// Only graph metadata and caller-supplied object IDs are stored; raw Git
/// objects and verified object hashes are outside this provider.
pub struct GitGraphStore {
    root: PathBuf,
    graph: GitGraphModel,
    _lock: File,
}

impl GitGraphStore {
    /// Open a private store directory, holding an exclusive writer lock until
    /// drop. Atomic replacement plus file and directory sync targets process
    /// crash recovery on a local filesystem honoring those operations.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, GitGraphError> {
        let root = root.as_ref();
        fs::create_dir_all(root)?;
        fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
        let metadata = fs::metadata(root)?;
        if !metadata.is_dir()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
        {
            return Err(GitGraphError::CorruptState);
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(root.join("writer.lock"))?;
        let lock_meta = lock.metadata()?;
        if !lock_meta.is_file()
            || lock_meta.uid() != unsafe { libc::geteuid() }
            || lock_meta.mode() & 0o077 != 0
        {
            return Err(GitGraphError::CorruptState);
        }
        // SAFETY: lock is a live descriptor and flock takes no pointer arguments.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(GitGraphError::StoreLocked);
        }
        let path = root.join("graph-v1.json");
        let graph = match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if !metadata.is_file()
                    || metadata.uid() != unsafe { libc::geteuid() }
                    || metadata.mode() & 0o077 != 0
                    || metadata.len() > MAX_STATE_BYTES
                {
                    return Err(GitGraphError::CorruptState);
                }
                let mut bytes = Vec::with_capacity(metadata.len() as usize);
                OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                    .open(&path)?
                    .take(MAX_STATE_BYTES + 1)
                    .read_to_end(&mut bytes)?;
                if bytes.len() as u64 > MAX_STATE_BYTES {
                    return Err(GitGraphError::CorruptState);
                }
                let graph: GitGraphModel =
                    serde_json::from_slice(&bytes).map_err(|_| GitGraphError::CorruptState)?;
                graph.validate_persisted()?;
                graph
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => GitGraphModel::default(),
            Err(error) => return Err(error.into()),
        };
        Ok(Self {
            root: root.to_path_buf(),
            graph,
            _lock: lock,
        })
    }

    pub fn insert(&mut self, object: GitObject) -> Result<(), GitGraphError> {
        let mut next = self.graph.clone();
        next.insert(object)?;
        self.persist(&next)?;
        self.graph = next;
        Ok(())
    }

    pub fn update_ref(
        &mut self,
        name: &str,
        expected: Option<&str>,
        target: &str,
        request_id: &str,
    ) -> Result<(), GitGraphError> {
        let mut next = self.graph.clone();
        next.update_ref(name, expected, target, request_id)?;
        self.persist(&next)?;
        self.graph = next;
        Ok(())
    }

    pub fn resolve(&self, name: &str) -> Result<&str, GitGraphError> {
        self.graph.resolve(name)
    }
    pub fn graph(&self) -> &GitGraphModel {
        &self.graph
    }

    pub fn diff_trees(
        &self,
        old_tree: &str,
        new_tree: &str,
        max_changes: usize,
    ) -> Result<Vec<TreeChange>, GitGraphError> {
        self.graph.diff_trees(old_tree, new_tree, max_changes)
    }

    pub fn preview_merge(
        &mut self,
        request_id: &str,
        base_commit: &str,
        ours_commit: &str,
        theirs_commit: &str,
        max_paths: usize,
    ) -> Result<MergePreviewReceipt, GitGraphError> {
        let mut next = self.graph.clone();
        let receipt = next.preview_merge(
            request_id,
            base_commit,
            ours_commit,
            theirs_commit,
            max_paths,
        )?;
        self.persist(&next)?;
        self.graph = next;
        Ok(receipt)
    }

    fn persist(&self, next: &GitGraphModel) -> Result<(), GitGraphError> {
        let bytes = serde_json::to_vec(next).map_err(|_| GitGraphError::CorruptState)?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(GitGraphError::Capacity);
        }
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = self
            .root
            .join(format!(".graph-{}-{sequence}.tmp", std::process::id()));
        let result = (|| -> Result<(), GitGraphError> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                .open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temporary, self.root.join("graph-v1.json"))?;
            File::open(&self.root)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }
}

impl GitGraphModel {
    fn validate_persisted(&self) -> Result<(), GitGraphError> {
        if self.objects.len() > MAX_OBJECTS
            || self.refs.len() > MAX_REFS
            || self.receipts.len() > MAX_RECEIPTS
            || self.merge_receipts.len() > MAX_MERGE_RECEIPTS
        {
            return Err(GitGraphError::CorruptState);
        }
        for (key, object) in &self.objects {
            if key != object.object_id()
                || !valid_oid(key)
                || validate_object_shape(object).is_err()
            {
                return Err(GitGraphError::CorruptState);
            }
        }
        // Incomplete objects can be staged for later insertion, but published
        // refs may only point into a complete, acyclic commit graph.
        for (name, target) in &self.refs {
            if validate_ref(name).is_err()
                || !matches!(self.objects.get(target), Some(GitObject::Commit { .. }))
            {
                return Err(GitGraphError::CorruptState);
            }
        }
        for (request_id, receipt) in &self.receipts {
            if !valid_id(request_id)
                || validate_ref(&receipt.name).is_err()
                || !valid_oid(&receipt.target)
                || receipt.expected.as_deref().is_some_and(|id| !valid_oid(id))
            {
                return Err(GitGraphError::CorruptState);
            }
        }
        for (request_id, receipt) in &self.merge_receipts {
            if !valid_id(request_id)
                || receipt.request_id != *request_id
                || !valid_oid(&receipt.base_commit)
                || !valid_oid(&receipt.ours_commit)
                || !valid_oid(&receipt.theirs_commit)
                || receipt.max_paths > MAX_MERGE_PATHS
                || receipt.paths.len() > receipt.max_paths
                || receipt.paths.len() > MAX_MERGE_PATHS
                || !matches!(
                    self.objects.get(&receipt.base_commit),
                    Some(GitObject::Commit { .. })
                )
                || !matches!(
                    self.objects.get(&receipt.ours_commit),
                    Some(GitObject::Commit { .. })
                )
                || !matches!(
                    self.objects.get(&receipt.theirs_commit),
                    Some(GitObject::Commit { .. })
                )
                || receipt
                    .paths
                    .windows(2)
                    .any(|pair| pair[0].path >= pair[1].path)
                || receipt.paths.iter().any(|path| {
                    !valid_tree_path(&path.path)
                        || [path.base.as_ref(), path.ours.as_ref(), path.theirs.as_ref()]
                            .into_iter()
                            .flatten()
                            .any(|object| {
                                !valid_oid(&object.object_id)
                                    || !matches!(
                                        object.mode,
                                        0o100644 | 0o100755 | 0o120000 | 0o160000
                                    )
                            })
                        || [
                            &path.base_directory,
                            &path.ours_directory,
                            &path.theirs_directory,
                        ]
                        .into_iter()
                        .flatten()
                        .any(|id| {
                            !valid_oid(id)
                                || !matches!(self.objects.get(id), Some(GitObject::Tree { .. }))
                        })
                })
            {
                return Err(GitGraphError::CorruptState);
            }
        }
        if (!self.refs.is_empty() || !self.merge_receipts.is_empty())
            && self.validate_complete().is_err()
        {
            return Err(GitGraphError::CorruptState);
        }
        Ok(())
    }

    /// Insert an immutable object after validating its direct graph edges.
    /// Objects may be loaded in any order; validate_complete checks closure.
    pub fn insert(&mut self, object: GitObject) -> Result<(), GitGraphError> {
        if !valid_oid(object.object_id()) {
            return Err(GitGraphError::InvalidObject);
        }
        validate_object_shape(&object)?;
        if let Some(old) = self.objects.get(object.object_id()) {
            return if old == &object {
                Ok(())
            } else {
                Err(GitGraphError::ObjectConflict)
            };
        }
        if self.objects.len() >= MAX_OBJECTS {
            return Err(GitGraphError::Capacity);
        }
        self.objects.insert(object.object_id().to_owned(), object);
        Ok(())
    }

    pub fn validate_complete(&self) -> Result<(), GitGraphError> {
        for object in self.objects.values() {
            if object
                .edges()
                .iter()
                .any(|edge| !self.objects.contains_key(*edge))
            {
                return Err(GitGraphError::MissingObject);
            }
            let types_match = match object {
                GitObject::Blob { .. } => true,
                GitObject::Tree { entries, .. } => entries.iter().all(|entry| {
                    matches!(
                        (entry.mode, self.objects.get(&entry.object_id)),
                        (0o100644 | 0o100755 | 0o120000, Some(GitObject::Blob { .. }))
                            | (0o040000, Some(GitObject::Tree { .. }))
                            | (0o160000, Some(GitObject::Commit { .. }))
                    )
                }),
                GitObject::Commit { tree, parents, .. } => {
                    matches!(self.objects.get(tree), Some(GitObject::Tree { .. }))
                        && parents.iter().all(|parent| {
                            matches!(self.objects.get(parent), Some(GitObject::Commit { .. }))
                        })
                }
                GitObject::Tag { target, .. } => self.objects.contains_key(target),
            };
            if !types_match {
                return Err(GitGraphError::InvalidObject);
            }
        }
        // Object references in a valid Git object store form a DAG. Since
        // this model accepts externally supplied IDs, check cycles explicitly.
        let mut visited = BTreeSet::new();
        for id in self.objects.keys() {
            if visited.contains(id) {
                continue;
            }
            let mut active = BTreeSet::new();
            let mut stack = vec![(id.as_str(), false)];
            while let Some((current, exiting)) = stack.pop() {
                if exiting {
                    active.remove(current);
                    visited.insert(current.to_owned());
                    continue;
                }
                if visited.contains(current) {
                    continue;
                }
                if !active.insert(current.to_owned()) {
                    return Err(GitGraphError::InvalidObject);
                }
                stack.push((current, true));
                if let Some(object) = self.objects.get(current) {
                    for edge in object.edges() {
                        if active.contains(edge) {
                            return Err(GitGraphError::InvalidObject);
                        }
                        if !visited.contains(edge) {
                            stack.push((edge, false));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Resolve once and return the immutable commit ID the caller should use
    /// throughout one operation, even if the ref subsequently moves.
    pub fn resolve(&self, name: &str) -> Result<&str, GitGraphError> {
        validate_ref(name)?;
        let target = self.refs.get(name).ok_or(GitGraphError::MissingObject)?;
        match self.objects.get(target) {
            Some(GitObject::Commit { .. }) => Ok(target),
            Some(_) => Err(GitGraphError::InvalidObject),
            None => Err(GitGraphError::MissingObject),
        }
    }

    /// Compare-and-swap a ref with an idempotency receipt. The target must be
    /// an existing commit in a complete graph.
    pub fn update_ref(
        &mut self,
        name: &str,
        expected: Option<&str>,
        target: &str,
        request_id: &str,
    ) -> Result<(), GitGraphError> {
        validate_ref(name)?;
        if !valid_id(request_id) || !valid_oid(target) || expected.is_some_and(|v| !valid_oid(v)) {
            return Err(GitGraphError::InvalidObject);
        }
        if let Some(old) = self.receipts.get(request_id) {
            return if old.name == name
                && old.expected.as_deref() == expected
                && old.target == target
            {
                Ok(())
            } else {
                Err(GitGraphError::RequestConflict)
            };
        }
        if self.receipts.len() >= MAX_RECEIPTS {
            return Err(GitGraphError::Capacity);
        }
        self.validate_complete()?;
        if !matches!(self.objects.get(target), Some(GitObject::Commit { .. })) {
            return Err(GitGraphError::MissingObject);
        }
        let current = self.refs.get(name).cloned();
        if current.as_deref() != expected {
            return Err(GitGraphError::RefConflict { current });
        }
        if self.refs.len() >= MAX_REFS && !self.refs.contains_key(name) {
            return Err(GitGraphError::Capacity);
        }
        self.refs.insert(name.to_owned(), target.to_owned());
        self.receipts.insert(
            request_id.to_owned(),
            RefReceipt {
                name: name.to_owned(),
                expected: expected.map(str::to_owned),
                target: target.to_owned(),
            },
        );
        Ok(())
    }

    pub fn object(&self, object_id: &str) -> Option<&GitObject> {
        self.objects.get(object_id)
    }

    /// Compare two trees by path and supplied object IDs. Directory traversal
    /// is iterative; the returned changes are sorted by raw path bytes. This
    /// fails with DiffLimitExceeded before returning a partial result and does
    /// not inspect or hash blob contents.
    pub fn diff_trees(
        &self,
        old_tree: &str,
        new_tree: &str,
        max_changes: usize,
    ) -> Result<Vec<TreeChange>, GitGraphError> {
        self.validate_complete()?;
        if !matches!(self.objects.get(old_tree), Some(GitObject::Tree { .. }))
            || !matches!(self.objects.get(new_tree), Some(GitObject::Tree { .. }))
        {
            return Err(GitGraphError::InvalidObject);
        }
        let mut stack = vec![DiffNode {
            path: Vec::new(),
            depth: 0,
            old: Some((old_tree.to_owned(), 0o040000)),
            new: Some((new_tree.to_owned(), 0o040000)),
        }];
        let mut changes = Vec::new();
        while let Some(node) = stack.pop() {
            let old_is_tree = node.old.as_ref().is_some_and(|(_, mode)| *mode == 0o040000);
            let new_is_tree = node.new.as_ref().is_some_and(|(_, mode)| *mode == 0o040000);
            let descend = (old_is_tree && (new_is_tree || node.new.is_none()))
                || (new_is_tree && node.old.is_none());
            if descend {
                if node.depth >= MAX_TREE_DEPTH {
                    return Err(GitGraphError::TreeDepthExceeded {
                        limit: MAX_TREE_DEPTH,
                    });
                }
                if let (Some((old_id, _)), Some((new_id, _))) = (&node.old, &node.new) {
                    if old_id == new_id {
                        continue;
                    }
                }
                let old_entries = node.old.as_ref().and_then(|(id, _)| self.tree_entries(id));
                let new_entries = node.new.as_ref().and_then(|(id, _)| self.tree_entries(id));
                let mut names = BTreeSet::new();
                if let Some(entries) = old_entries.as_ref() {
                    names.extend(entries.keys().cloned());
                }
                if let Some(entries) = new_entries.as_ref() {
                    names.extend(entries.keys().cloned());
                }
                for name in names.into_iter().rev() {
                    let old = old_entries
                        .as_ref()
                        .and_then(|entries| entries.get(&name))
                        .cloned();
                    let new = new_entries
                        .as_ref()
                        .and_then(|entries| entries.get(&name))
                        .cloned();
                    let mut path = node.path.clone();
                    if !path.is_empty() {
                        path.push(b'/');
                    }
                    path.extend_from_slice(&name);
                    stack.push(DiffNode {
                        path,
                        depth: node.depth + 1,
                        old,
                        new,
                    });
                }
                continue;
            }

            let kind = match (&node.old, &node.new) {
                (None, Some(_)) => Some(TreeChangeKind::Added),
                (Some(_), None) => Some(TreeChangeKind::Removed),
                (Some((old_id, old_mode)), Some((new_id, new_mode)))
                    if old_id != new_id || old_mode != new_mode =>
                {
                    Some(TreeChangeKind::Changed)
                }
                _ => None,
            };
            if let Some(kind) = kind {
                if changes.len() >= max_changes {
                    return Err(GitGraphError::DiffLimitExceeded { limit: max_changes });
                }
                changes.push(TreeChange {
                    path: node.path,
                    kind,
                    old_object_id: node.old.as_ref().map(|(id, _)| id.clone()),
                    new_object_id: node.new.as_ref().map(|(id, _)| id.clone()),
                    old_mode: node.old.map(|(_, mode)| mode),
                    new_mode: node.new.map(|(_, mode)| mode),
                });
            }
        }
        changes.sort_by(|left, right| left.path.cmp(&right.path));
        Ok(changes)
    }

    /// Record a deterministic, non-mutating three-way merge preview. Results
    /// describe path-level choices and conflicts but never apply those choices
    /// or update refs. Exact retries return the stored receipt.
    pub fn preview_merge(
        &mut self,
        request_id: &str,
        base_commit: &str,
        ours_commit: &str,
        theirs_commit: &str,
        max_paths: usize,
    ) -> Result<MergePreviewReceipt, GitGraphError> {
        if !valid_id(request_id)
            || !valid_oid(base_commit)
            || !valid_oid(ours_commit)
            || !valid_oid(theirs_commit)
        {
            return Err(GitGraphError::InvalidObject);
        }
        if max_paths > MAX_MERGE_PATHS {
            return Err(GitGraphError::MergeLimitExceeded {
                limit: MAX_MERGE_PATHS,
            });
        }
        if let Some(receipt) = self.merge_receipts.get(request_id) {
            return if receipt.base_commit == base_commit
                && receipt.ours_commit == ours_commit
                && receipt.theirs_commit == theirs_commit
                && receipt.max_paths == max_paths
            {
                Ok(receipt.clone())
            } else {
                Err(GitGraphError::RequestConflict)
            };
        }
        if self.merge_receipts.len() >= MAX_MERGE_RECEIPTS {
            return Err(GitGraphError::Capacity);
        }
        self.validate_complete()?;
        let base_tree = self.commit_tree(base_commit)?;
        let ours_tree = self.commit_tree(ours_commit)?;
        let theirs_tree = self.commit_tree(theirs_commit)?;
        let base = self.flatten_tree(base_tree)?;
        let ours = self.flatten_tree(ours_tree)?;
        let theirs = self.flatten_tree(theirs_tree)?;
        let mut all_paths = BTreeSet::new();
        all_paths.extend(base.leaves.keys().cloned());
        all_paths.extend(ours.leaves.keys().cloned());
        all_paths.extend(theirs.leaves.keys().cloned());
        let mut paths = Vec::new();
        for path in all_paths {
            let base_value = base.leaves.get(&path).cloned();
            let ours_value = ours.leaves.get(&path).cloned();
            let theirs_value = theirs.leaves.get(&path).cloned();
            let structural_conflict = (ours_value.is_some()
                && theirs.directories.contains_key(&path))
                || (theirs_value.is_some() && ours.directories.contains_key(&path))
                || has_leaf_ancestor(&ours.leaves, &path) && theirs_value.is_some()
                || has_leaf_ancestor(&theirs.leaves, &path) && ours_value.is_some();
            if base_value == ours_value && ours_value == theirs_value && !structural_conflict {
                continue;
            }
            let disposition = if structural_conflict {
                MergeDisposition::Conflict
            } else if ours_value == theirs_value {
                MergeDisposition::Converged
            } else if ours_value == base_value {
                MergeDisposition::TheirsOnly
            } else if theirs_value == base_value {
                MergeDisposition::OursOnly
            } else {
                MergeDisposition::Conflict
            };
            if paths.len() >= max_paths {
                return Err(GitGraphError::MergeLimitExceeded { limit: max_paths });
            }
            paths.push(MergePathReceipt {
                path: path.clone(),
                base: base_value,
                ours: ours_value,
                theirs: theirs_value,
                base_directory: base.directories.get(&path).cloned(),
                ours_directory: ours.directories.get(&path).cloned(),
                theirs_directory: theirs.directories.get(&path).cloned(),
                disposition,
            });
        }
        let receipt = MergePreviewReceipt {
            request_id: request_id.to_owned(),
            max_paths,
            base_commit: base_commit.to_owned(),
            ours_commit: ours_commit.to_owned(),
            theirs_commit: theirs_commit.to_owned(),
            paths,
        };
        self.merge_receipts
            .insert(request_id.to_owned(), receipt.clone());
        Ok(receipt)
    }

    fn commit_tree(&self, commit_id: &str) -> Result<&str, GitGraphError> {
        match self.objects.get(commit_id) {
            Some(GitObject::Commit { tree, .. }) => Ok(tree),
            Some(_) => Err(GitGraphError::InvalidObject),
            None => Err(GitGraphError::MissingObject),
        }
    }

    fn flatten_tree(&self, root: &str) -> Result<FlattenedTree, GitGraphError> {
        let mut flattened = FlattenedTree::default();
        let mut stack = vec![(root.to_owned(), Vec::new(), 0usize)];
        let mut visited_count = 0usize;
        while let Some((tree_id, prefix, depth)) = stack.pop() {
            let entries = self
                .tree_entries(&tree_id)
                .ok_or(GitGraphError::InvalidObject)?;
            for (name, (object_id, mode)) in entries.into_iter().rev() {
                visited_count += 1;
                if visited_count > MAX_MERGE_PATHS {
                    return Err(GitGraphError::MergeLimitExceeded {
                        limit: MAX_MERGE_PATHS,
                    });
                }
                let mut path = prefix.clone();
                if !path.is_empty() {
                    path.push(b'/');
                }
                path.extend_from_slice(&name);
                if mode == 0o040000 {
                    if depth >= MAX_TREE_DEPTH {
                        return Err(GitGraphError::TreeDepthExceeded {
                            limit: MAX_TREE_DEPTH,
                        });
                    }
                    flattened
                        .directories
                        .insert(path.clone(), object_id.clone());
                    stack.push((object_id, path, depth + 1));
                } else {
                    flattened
                        .leaves
                        .insert(path, MergeObjectRef { object_id, mode });
                }
            }
        }
        Ok(flattened)
    }

    fn tree_entries(&self, id: &str) -> Option<BTreeMap<Vec<u8>, (String, u32)>> {
        match self.objects.get(id)? {
            GitObject::Tree { entries, .. } => Some(
                entries
                    .iter()
                    .map(|entry| (entry.name.clone(), (entry.object_id.clone(), entry.mode)))
                    .collect(),
            ),
            _ => None,
        }
    }
}

fn validate_object_shape(object: &GitObject) -> Result<(), GitGraphError> {
    match object {
        GitObject::Blob { .. } => Ok(()),
        GitObject::Tree { entries, .. } => {
            if entries.len() > MAX_TREE_ENTRIES {
                return Err(GitGraphError::InvalidTree);
            }
            let mut names = BTreeSet::new();
            for entry in entries {
                if entry.name.is_empty()
                    || entry.name.len() > MAX_TREE_NAME_BYTES
                    || entry.name.iter().any(|b| *b == 0 || *b == b'/')
                    || !names.insert(entry.name.clone())
                    || !valid_oid(&entry.object_id)
                    || !matches!(
                        entry.mode,
                        0o100644 | 0o100755 | 0o120000 | 0o040000 | 0o160000
                    )
                {
                    return Err(GitGraphError::InvalidTree);
                }
            }
            Ok(())
        }
        GitObject::Commit { tree, parents, .. } => {
            if !valid_oid(tree)
                || parents.len() > MAX_COMMIT_PARENTS
                || parents.iter().any(|v| !valid_oid(v))
            {
                return Err(GitGraphError::InvalidObject);
            }
            Ok(())
        }
        GitObject::Tag { target, .. } if valid_oid(target) => Ok(()),
        GitObject::Tag { .. } => Err(GitGraphError::InvalidObject),
    }
}

fn valid_oid(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|b| b.is_ascii_hexdigit())
}
fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn has_leaf_ancestor(leaves: &BTreeMap<Vec<u8>, MergeObjectRef>, path: &[u8]) -> bool {
    path.iter()
        .enumerate()
        .filter(|(_, byte)| **byte == b'/')
        .any(|(index, _)| leaves.contains_key(&path[..index]))
}

fn valid_tree_path(path: &[u8]) -> bool {
    !path.is_empty()
        && path.split(|byte| *byte == b'/').all(|component| {
            !component.is_empty()
                && component.len() <= MAX_TREE_NAME_BYTES
                && !component.contains(&0)
        })
}

fn validate_ref(name: &str) -> Result<(), GitGraphError> {
    if !name.starts_with("refs/")
        || name.len() > 256
        || name.ends_with('/')
        || name.contains("..")
        || name.contains("@{")
        || name.bytes().any(|b| {
            b <= 0x20
                || b == 0x7f
                || b == b'~'
                || b == b'^'
                || b == b':'
                || b == b'?'
                || b == b'*'
                || b == b'['
                || b == b'\\'
        })
        || name
            .split('/')
            .any(|part| part.is_empty() || part.starts_with('.') || part.ends_with(".lock"))
    {
        return Err(GitGraphError::InvalidRef);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn oid(ch: char) -> String {
        std::iter::repeat_n(ch, 40).collect()
    }
    fn graph() -> GitGraphModel {
        let mut g = GitGraphModel::default();
        let blob = oid('a');
        let tree = oid('b');
        let commit = oid('c');
        g.insert(GitObject::Blob {
            object_id: blob.clone(),
        })
        .unwrap();
        g.insert(GitObject::Tree {
            object_id: tree.clone(),
            entries: vec![TreeEntry {
                name: b"raw-name".to_vec(),
                mode: 0o100644,
                object_id: blob,
            }],
        })
        .unwrap();
        g.insert(GitObject::Commit {
            object_id: commit,
            tree,
            parents: vec![],
        })
        .unwrap();
        g
    }
    #[test]
    fn guarded_ref_update_is_idempotent_and_resolution_is_pinned() {
        let mut g = graph();
        let commit = oid('c');
        g.update_ref("refs/heads/main", None, &commit, "r1")
            .unwrap();
        assert_eq!(g.resolve("refs/heads/main"), Ok(commit.as_str()));
        assert_eq!(g.update_ref("refs/heads/main", None, &commit, "r1"), Ok(()));
        assert_eq!(
            g.update_ref("refs/heads/main", None, &commit, "r2"),
            Err(GitGraphError::RefConflict {
                current: Some(commit.clone())
            })
        );
        assert_eq!(
            g.update_ref("refs/heads/main", None, &commit, "r1x"),
            Err(GitGraphError::RefConflict {
                current: Some(commit)
            })
        );
    }
    #[test]
    fn graph_closure_and_raw_tree_names_are_checked() {
        let mut g = graph();
        assert_eq!(g.validate_complete(), Ok(()));
        let bad = GitObject::Tree {
            object_id: oid('d'),
            entries: vec![TreeEntry {
                name: b"a/b".to_vec(),
                mode: 0o100644,
                object_id: oid('a'),
            }],
        };
        assert_eq!(g.insert(bad), Err(GitGraphError::InvalidTree));
        g.insert(GitObject::Commit {
            object_id: oid('e'),
            tree: oid('f'),
            parents: vec![],
        })
        .unwrap();
        assert_eq!(g.validate_complete(), Err(GitGraphError::MissingObject));
    }

    #[test]
    fn tree_modes_and_commit_edges_require_matching_object_types() {
        let mut g = GitGraphModel::default();
        let blob = oid('a');
        let tree = oid('b');
        g.insert(GitObject::Blob {
            object_id: blob.clone(),
        })
        .unwrap();
        g.insert(GitObject::Tree {
            object_id: tree.clone(),
            entries: vec![TreeEntry {
                name: b"child".to_vec(),
                mode: 0o040000,
                object_id: blob,
            }],
        })
        .unwrap();
        assert_eq!(g.validate_complete(), Err(GitGraphError::InvalidObject));
        g.insert(GitObject::Commit {
            object_id: oid('c'),
            tree,
            parents: vec![],
        })
        .unwrap();
        assert_eq!(g.validate_complete(), Err(GitGraphError::InvalidObject));
    }

    #[test]
    fn tree_walk_rejects_excessive_nesting_before_building_paths() {
        let mut graph = GitGraphModel::default();
        let blob = "f".repeat(40);
        graph
            .insert(GitObject::Blob {
                object_id: blob.clone(),
            })
            .unwrap();
        let empty = "e".repeat(40);
        graph
            .insert(GitObject::Tree {
                object_id: empty.clone(),
                entries: vec![],
            })
            .unwrap();

        let ids = (0..=MAX_TREE_DEPTH + 1)
            .map(|n| format!("{n:040x}"))
            .collect::<Vec<_>>();
        for index in (0..ids.len()).rev() {
            let entry = if index + 1 == ids.len() {
                TreeEntry {
                    name: b"leaf".to_vec(),
                    mode: 0o100644,
                    object_id: blob.clone(),
                }
            } else {
                TreeEntry {
                    name: b"dir".to_vec(),
                    mode: 0o040000,
                    object_id: ids[index + 1].clone(),
                }
            };
            graph
                .insert(GitObject::Tree {
                    object_id: ids[index].clone(),
                    entries: vec![entry],
                })
                .unwrap();
        }
        assert_eq!(graph.validate_complete(), Ok(()));
        assert_eq!(
            graph.diff_trees(&ids[0], &empty, MAX_MERGE_PATHS),
            Err(GitGraphError::TreeDepthExceeded {
                limit: MAX_TREE_DEPTH,
            })
        );
    }

    fn temporary_store(name: &str) -> std::path::PathBuf {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "ozmaos-git-graph-{name}-{}-{timestamp}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn open_store(path: &std::path::Path) -> Result<GitGraphStore, GitGraphError> {
        crate::test_support::retry_fork_inherited_lock(
            || GitGraphStore::open(path),
            |error| matches!(error, GitGraphError::StoreLocked),
        )
    }

    #[test]
    fn local_store_reopens_ref_and_idempotency_receipt() {
        let path = temporary_store("reopen");
        let commit = oid('c');
        {
            let mut store = open_store(&path).unwrap();
            assert_eq!(
                GitGraphStore::open(&path).err(),
                Some(GitGraphError::StoreLocked)
            );
            let graph = graph();
            for object in graph.objects.values() {
                store.insert(object.clone()).unwrap();
            }
            store
                .update_ref("refs/heads/main", None, &commit, "publish-1")
                .unwrap();
        }
        {
            let mut reopened = open_store(&path).unwrap();
            assert_eq!(reopened.resolve("refs/heads/main"), Ok(commit.as_str()));
            assert_eq!(
                reopened.update_ref("refs/heads/main", None, &commit, "publish-1"),
                Ok(())
            );
            assert_eq!(
                reopened.update_ref("refs/heads/other", None, &commit, "publish-1"),
                Err(GitGraphError::RequestConflict)
            );
        }
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn local_store_rejects_corrupt_state_on_reopen() {
        let path = temporary_store("corrupt");
        {
            let store = open_store(&path).unwrap();
            drop(store);
        }
        fs::write(path.join("graph-v1.json"), b"not json").unwrap();
        assert_eq!(
            GitGraphStore::open(&path).err(),
            Some(GitGraphError::CorruptState)
        );
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn tree_diff_walks_raw_paths_sorts_changes_and_enforces_limit() {
        let mut graph = GitGraphModel::default();
        let blob_ids = ['a', 'b', 'c', 'e', 'f']
            .into_iter()
            .map(oid)
            .collect::<Vec<_>>();
        for id in &blob_ids {
            graph
                .insert(GitObject::Blob {
                    object_id: id.clone(),
                })
                .unwrap();
        }
        let old_sub = oid('d');
        let new_sub = oid('7');
        graph
            .insert(GitObject::Tree {
                object_id: old_sub.clone(),
                entries: vec![TreeEntry {
                    name: b"drop".to_vec(),
                    mode: 0o100644,
                    object_id: oid('e'),
                }],
            })
            .unwrap();
        graph
            .insert(GitObject::Tree {
                object_id: new_sub.clone(),
                entries: vec![TreeEntry {
                    name: b"add".to_vec(),
                    mode: 0o100644,
                    object_id: oid('e'),
                }],
            })
            .unwrap();
        let old_root = oid('8');
        let new_root = oid('9');
        graph
            .insert(GitObject::Tree {
                object_id: old_root.clone(),
                entries: vec![
                    TreeEntry {
                        name: vec![0x80],
                        mode: 0o100644,
                        object_id: oid('a'),
                    },
                    TreeEntry {
                        name: b"changed".to_vec(),
                        mode: 0o100644,
                        object_id: oid('b'),
                    },
                    TreeEntry {
                        name: b"gone".to_vec(),
                        mode: 0o100644,
                        object_id: oid('c'),
                    },
                    TreeEntry {
                        name: b"sub".to_vec(),
                        mode: 0o040000,
                        object_id: old_sub,
                    },
                ],
            })
            .unwrap();
        graph
            .insert(GitObject::Tree {
                object_id: new_root.clone(),
                entries: vec![
                    TreeEntry {
                        name: vec![0x80],
                        mode: 0o100644,
                        object_id: oid('f'),
                    },
                    TreeEntry {
                        name: b"changed".to_vec(),
                        mode: 0o100644,
                        object_id: oid('b'),
                    },
                    TreeEntry {
                        name: b"new".to_vec(),
                        mode: 0o100644,
                        object_id: oid('c'),
                    },
                    TreeEntry {
                        name: b"sub".to_vec(),
                        mode: 0o040000,
                        object_id: new_sub,
                    },
                ],
            })
            .unwrap();

        assert_eq!(
            graph.diff_trees(&old_root, &new_root, 4),
            Err(GitGraphError::DiffLimitExceeded { limit: 4 })
        );
        let changes = graph.diff_trees(&old_root, &new_root, 5).unwrap();
        assert_eq!(
            changes
                .iter()
                .map(|change| change.path.clone())
                .collect::<Vec<_>>(),
            vec![
                b"gone".to_vec(),
                b"new".to_vec(),
                b"sub/add".to_vec(),
                b"sub/drop".to_vec(),
                vec![0x80],
            ]
        );
        assert_eq!(changes[0].kind, TreeChangeKind::Removed);
        assert_eq!(changes[1].kind, TreeChangeKind::Added);
        assert_eq!(changes[2].kind, TreeChangeKind::Added);
        assert_eq!(changes[3].kind, TreeChangeKind::Removed);
        assert_eq!(changes[4].kind, TreeChangeKind::Changed);
        assert_eq!(changes[4].old_object_id.as_deref(), Some(oid('a').as_str()));
        assert_eq!(changes[4].new_object_id.as_deref(), Some(oid('f').as_str()));
    }

    fn merge_fixture() -> (GitGraphModel, String, String, String) {
        let mut graph = GitGraphModel::default();
        for id in ['a', 'b', 'c', 'd'] {
            graph
                .insert(GitObject::Blob { object_id: oid(id) })
                .unwrap();
        }
        let nested = oid('2');
        graph
            .insert(GitObject::Tree {
                object_id: nested.clone(),
                entries: vec![TreeEntry {
                    name: b"kid".to_vec(),
                    mode: 0o100644,
                    object_id: oid('c'),
                }],
            })
            .unwrap();
        let base_tree = oid('3');
        let ours_tree = oid('4');
        let theirs_tree = oid('5');
        let tree =
            |object_id: String, entries: Vec<TreeEntry>| GitObject::Tree { object_id, entries };
        graph
            .insert(tree(
                base_tree.clone(),
                vec![
                    TreeEntry {
                        name: b"edit".to_vec(),
                        mode: 0o100644,
                        object_id: oid('a'),
                    },
                    TreeEntry {
                        name: b"same".to_vec(),
                        mode: 0o100644,
                        object_id: oid('a'),
                    },
                    TreeEntry {
                        name: b"shape".to_vec(),
                        mode: 0o100644,
                        object_id: oid('a'),
                    },
                ],
            ))
            .unwrap();
        graph
            .insert(tree(
                ours_tree.clone(),
                vec![
                    TreeEntry {
                        name: b"edit".to_vec(),
                        mode: 0o100644,
                        object_id: oid('b'),
                    },
                    TreeEntry {
                        name: b"same".to_vec(),
                        mode: 0o100644,
                        object_id: oid('d'),
                    },
                    TreeEntry {
                        name: b"ours".to_vec(),
                        mode: 0o100644,
                        object_id: oid('b'),
                    },
                    TreeEntry {
                        name: b"shape".to_vec(),
                        mode: 0o100644,
                        object_id: oid('a'),
                    },
                ],
            ))
            .unwrap();
        graph
            .insert(tree(
                theirs_tree.clone(),
                vec![
                    TreeEntry {
                        name: b"edit".to_vec(),
                        mode: 0o100644,
                        object_id: oid('c'),
                    },
                    TreeEntry {
                        name: b"same".to_vec(),
                        mode: 0o100644,
                        object_id: oid('d'),
                    },
                    TreeEntry {
                        name: b"shape".to_vec(),
                        mode: 0o040000,
                        object_id: nested,
                    },
                    TreeEntry {
                        name: b"theirs".to_vec(),
                        mode: 0o100644,
                        object_id: oid('c'),
                    },
                ],
            ))
            .unwrap();
        let base_commit = oid('6');
        let ours_commit = oid('7');
        let theirs_commit = oid('8');
        for (commit, tree_id) in [
            (&base_commit, &base_tree),
            (&ours_commit, &ours_tree),
            (&theirs_commit, &theirs_tree),
        ] {
            graph
                .insert(GitObject::Commit {
                    object_id: commit.clone(),
                    tree: tree_id.clone(),
                    parents: vec![],
                })
                .unwrap();
        }
        (graph, base_commit, ours_commit, theirs_commit)
    }

    #[test]
    fn merge_preview_persists_conflicts_and_never_moves_refs() {
        let (graph, base, ours, theirs) = merge_fixture();
        let path = temporary_store("merge");
        let expected_receipt;
        {
            let mut store = open_store(&path).unwrap();
            for object in graph.objects.values() {
                store.insert(object.clone()).unwrap();
            }
            store
                .update_ref("refs/heads/main", None, &ours, "set-main")
                .unwrap();
            let before = store.resolve("refs/heads/main").unwrap().to_owned();
            assert_eq!(
                store.preview_merge("merge-1", &base, &ours, &theirs, 5),
                Err(GitGraphError::MergeLimitExceeded { limit: 5 })
            );
            expected_receipt = store
                .preview_merge("merge-1", &base, &ours, &theirs, 6)
                .unwrap();
            assert_eq!(store.resolve("refs/heads/main"), Ok(before.as_str()));
            let entries = &expected_receipt.paths;
            assert_eq!(entries.len(), 6);
            assert_eq!(entries[0].path, b"edit");
            assert_eq!(entries[0].disposition, MergeDisposition::Conflict);
            assert_eq!(entries[1].path, b"ours");
            assert_eq!(entries[1].disposition, MergeDisposition::OursOnly);
            assert_eq!(entries[2].path, b"same");
            assert_eq!(entries[2].disposition, MergeDisposition::Converged);
            assert_eq!(entries[3].path, b"shape");
            assert_eq!(entries[3].disposition, MergeDisposition::Conflict);
            assert!(entries[3].theirs_directory.is_some());
            assert_eq!(entries[4].path, b"shape/kid");
            assert_eq!(entries[4].disposition, MergeDisposition::Conflict);
            assert_eq!(entries[5].path, b"theirs");
            assert_eq!(entries[5].disposition, MergeDisposition::TheirsOnly);
            assert_eq!(
                store.preview_merge("merge-1", &base, &ours, &theirs, 6),
                Ok(expected_receipt.clone())
            );
            assert_eq!(
                store.preview_merge("merge-1", &base, &theirs, &ours, 6),
                Err(GitGraphError::RequestConflict)
            );
        }
        {
            let mut reopened = open_store(&path).unwrap();
            assert_eq!(
                reopened.preview_merge("merge-1", &base, &ours, &theirs, 6),
                Ok(expected_receipt)
            );
            assert_eq!(reopened.resolve("refs/heads/main"), Ok(ours.as_str()));
        }
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn canonical_git_object_payload_hashes_verify_sha1_and_sha256() {
        let payload = b"hello\n";
        let sha1 = "ce013625030ba8dba906f756967f9e9ca394464a";
        let sha256 = "2cf8d83d9ee29543b34a87727421fdecb7e3f3a183d337639025de576db9ebb4";
        assert_eq!(
            compute_git_object_id(GitObjectKind::Blob, GitObjectFormat::Sha1, payload),
            Ok(sha1.to_owned())
        );
        assert_eq!(
            compute_git_object_id(GitObjectKind::Blob, GitObjectFormat::Sha256, payload),
            Ok(sha256.to_owned())
        );
        assert_eq!(
            verify_git_object_payload(sha1, GitObjectKind::Blob, payload),
            Ok(())
        );
        assert_eq!(
            verify_git_object_payload(sha256, GitObjectKind::Blob, payload),
            Ok(())
        );
        assert_eq!(
            verify_git_object_payload(sha1, GitObjectKind::Tree, payload),
            Err(GitGraphError::DigestMismatch)
        );
        assert_eq!(
            verify_git_object_payload(sha1, GitObjectKind::Blob, b"hello"),
            Err(GitGraphError::DigestMismatch)
        );
    }

    #[test]
    fn git_object_payload_verifier_rejects_oversized_input_and_bad_id() {
        let oversized = vec![0; MAX_GIT_OBJECT_PAYLOAD_BYTES + 1];
        assert_eq!(
            compute_git_object_id(GitObjectKind::Blob, GitObjectFormat::Sha1, &oversized),
            Err(GitGraphError::PayloadTooLarge)
        );
        assert_eq!(
            verify_git_object_payload("not-an-object-id", GitObjectKind::Blob, b"x"),
            Err(GitGraphError::InvalidObject)
        );
    }

    #[test]
    fn cyclic_commit_parent_edges_are_rejected() {
        let mut g = graph();
        let first = oid('d');
        let second = oid('e');
        let tree = oid('b');
        g.insert(GitObject::Commit {
            object_id: first.clone(),
            tree: tree.clone(),
            parents: vec![second.clone()],
        })
        .unwrap();
        g.insert(GitObject::Commit {
            object_id: second,
            tree,
            parents: vec![first],
        })
        .unwrap();
        assert_eq!(g.validate_complete(), Err(GitGraphError::InvalidObject));
    }
    #[test]
    fn malformed_refs_and_conflicting_request_receipts_fail_closed() {
        let mut g = graph();
        let commit = oid('c');
        assert_eq!(
            g.update_ref("refs/heads/../main", None, &commit, "r"),
            Err(GitGraphError::InvalidRef)
        );
        g.update_ref("refs/heads/main", None, &commit, "r").unwrap();
        assert_eq!(
            g.update_ref("refs/heads/other", None, &commit, "r"),
            Err(GitGraphError::RequestConflict)
        );
    }
}
