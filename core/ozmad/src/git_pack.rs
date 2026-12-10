//! Bounded reader for Git packfile v2/v3 streams.
//!
//! Pack entries are decoded and hashed before being returned. This helper is
//! read-only: it does not update refs, persist objects, or resolve thin-pack
//! bases supplied by a repository outside the pack.

use crate::git_graph::{compute_git_object_id, GitGraphError, GitObjectFormat, GitObjectKind};
use flate2::{Decompress, FlushDecompress, Status};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

const MAX_PACK_BYTES: usize = 64 * 1024 * 1024;
const MAX_OBJECTS: usize = 4096;
const MAX_OBJECT_BYTES: usize = 4 * 1024 * 1024;
const MAX_EXPANDED_BYTES: usize = 64 * 1024 * 1024;
const MAX_RESOLVED_BYTES: usize = 64 * 1024 * 1024;
const MAX_DELTA_DEPTH: u8 = 32;
const IO_CHUNK: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitPackObject {
    pub object_id: String,
    pub kind: GitObjectKind,
    pub payload: Vec<u8>,
    /// Byte offset of this entry in the pack, including its entry header.
    pub pack_offset: usize,
    /// Number of delta applications needed to reconstruct this object.
    pub delta_depth: u8,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GitPackStats {
    pub ordinary_objects: usize,
    pub ofs_delta_objects: usize,
    pub ref_delta_objects: usize,
    pub expanded_bytes: usize,
}

#[derive(Debug, Clone)]
struct ResolvedObject {
    kind: GitObjectKind,
    payload: Vec<u8>,
    delta_depth: u8,
}

#[derive(Debug)]
struct ResolutionState {
    objects: Vec<Option<ResolvedObject>>,
    by_id: HashMap<String, usize>,
    payload_bytes: usize,
}

/// Verify and decode every object in one complete v2/v3 packfile.
///
/// Delta bases may appear anywhere in the pack. Thin packs requiring a base
/// from the repository object database need an external lookup authority and
/// are rejected as missing-base errors.
pub fn parse_git_pack(
    pack: &[u8],
    format: GitObjectFormat,
) -> Result<(Vec<GitPackObject>, GitPackStats), GitGraphError> {
    if pack.len() > MAX_PACK_BYTES {
        return Err(GitGraphError::PayloadTooLarge);
    }
    let hash_len = match format {
        GitObjectFormat::Sha1 => 20,
        GitObjectFormat::Sha256 => 32,
    };
    if pack.len() < 12 + hash_len || &pack[..4] != b"PACK" {
        return Err(GitGraphError::InvalidObject);
    }
    let version = u32::from_be_bytes(pack[4..8].try_into().unwrap());
    if version != 2 && version != 3 {
        return Err(GitGraphError::InvalidObject);
    }
    let count = u32::from_be_bytes(pack[8..12].try_into().unwrap()) as usize;
    if count > MAX_OBJECTS {
        return Err(GitGraphError::Capacity);
    }
    let trailer_start = pack.len() - hash_len;
    if hash_bytes(format, &pack[..trailer_start]) != pack[trailer_start..] {
        return Err(GitGraphError::DigestMismatch);
    }

    let mut cursor = 12usize;
    let mut pending = Vec::with_capacity(count);
    let mut stats = GitPackStats::default();

    for _ in 0..count {
        let pack_offset = cursor;
        let (entry_type, declared_size) = parse_entry_header(pack, &mut cursor, trailer_start)?;
        let base = match entry_type {
            EntryType::OfsDelta => {
                let distance = parse_ofs_distance(pack, &mut cursor, trailer_start)?;
                if distance == 0 || distance > pack_offset {
                    return Err(GitGraphError::InvalidObject);
                }
                Some(PendingBase::Ofs(pack_offset - distance))
            }
            EntryType::RefDelta => {
                if cursor.saturating_add(hash_len) > trailer_start {
                    return Err(GitGraphError::InvalidObject);
                }
                let id = hex(&pack[cursor..cursor + hash_len]);
                cursor += hash_len;
                Some(PendingBase::Ref(id))
            }
            _ => None,
        };

        if declared_size > MAX_OBJECT_BYTES {
            return Err(GitGraphError::PayloadTooLarge);
        }
        let compressed = decompress_entry(pack, &mut cursor, trailer_start, declared_size)?;
        stats.expanded_bytes = stats
            .expanded_bytes
            .checked_add(compressed.len())
            .ok_or(GitGraphError::PayloadTooLarge)?;
        if stats.expanded_bytes > MAX_EXPANDED_BYTES {
            return Err(GitGraphError::PayloadTooLarge);
        }

        match entry_type {
            EntryType::Commit | EntryType::Tree | EntryType::Blob | EntryType::Tag => {
                stats.ordinary_objects += 1
            }
            EntryType::OfsDelta => stats.ofs_delta_objects += 1,
            EntryType::RefDelta => stats.ref_delta_objects += 1,
        }
        pending.push(PendingObject {
            pack_offset,
            entry_type,
            base,
            payload: compressed,
        });
    }
    if cursor != trailer_start {
        return Err(GitGraphError::InvalidObject);
    }
    let objects = resolve_objects(pending, format)?;
    Ok((objects, stats))
}

#[derive(Debug, Clone, Copy)]
enum EntryType {
    Commit,
    Tree,
    Blob,
    Tag,
    OfsDelta,
    RefDelta,
}

#[derive(Debug, Clone)]
enum PendingBase {
    Ofs(usize),
    Ref(String),
}

#[derive(Debug, Clone)]
struct PendingObject {
    pack_offset: usize,
    entry_type: EntryType,
    base: Option<PendingBase>,
    payload: Vec<u8>,
}

fn resolve_objects(
    pending: Vec<PendingObject>,
    format: GitObjectFormat,
) -> Result<Vec<GitPackObject>, GitGraphError> {
    let count = pending.len();
    let offsets: HashMap<usize, usize> = pending
        .iter()
        .enumerate()
        .map(|(index, entry)| (entry.pack_offset, index))
        .collect();
    let mut state = ResolutionState {
        objects: vec![None; count],
        by_id: HashMap::with_capacity(count),
        payload_bytes: 0,
    };

    for (index, entry) in pending.iter().enumerate() {
        let kind = match entry.entry_type {
            EntryType::Commit => GitObjectKind::Commit,
            EntryType::Tree => GitObjectKind::Tree,
            EntryType::Blob => GitObjectKind::Blob,
            EntryType::Tag => GitObjectKind::Tag,
            EntryType::OfsDelta | EntryType::RefDelta => continue,
        };
        insert_resolved(index, kind, entry.payload.clone(), 0, format, &mut state)?;
    }

    let mut remaining = state.objects.iter().filter(|entry| entry.is_none()).count();
    while remaining != 0 {
        let mut made_progress = false;
        for (index, entry) in pending.iter().enumerate() {
            if state.objects[index].is_some() {
                continue;
            }
            let base_index = match entry.base.as_ref().ok_or(GitGraphError::InvalidObject)? {
                PendingBase::Ofs(offset) => offsets.get(offset).copied(),
                PendingBase::Ref(object_id) => state.by_id.get(object_id).copied(),
            };
            let Some(base_index) = base_index else {
                continue;
            };
            let Some(base) = state.objects[base_index].as_ref() else {
                continue;
            };
            let (kind, payload, depth) = apply_delta(base, &entry.payload)?;
            insert_resolved(index, kind, payload, depth, format, &mut state)?;
            made_progress = true;
        }
        if !made_progress {
            // Unknown REF_DELTA OIDs are thin-pack bases or cyclic/malformed
            // dependencies. Neither can be resolved from this pack alone.
            return Err(GitGraphError::MissingObject);
        }
        remaining = state.objects.iter().filter(|entry| entry.is_none()).count();
    }

    let mut objects = Vec::with_capacity(count);
    for (index, entry) in pending.into_iter().enumerate() {
        let object = state.objects[index]
            .take()
            .ok_or(GitGraphError::MissingObject)?;
        objects.push(GitPackObject {
            object_id: object_id_for(&object, format)?,
            kind: object.kind,
            payload: object.payload,
            pack_offset: entry.pack_offset,
            delta_depth: object.delta_depth,
        });
    }
    Ok(objects)
}

fn insert_resolved(
    index: usize,
    kind: GitObjectKind,
    payload: Vec<u8>,
    delta_depth: u8,
    format: GitObjectFormat,
    state: &mut ResolutionState,
) -> Result<(), GitGraphError> {
    if payload.len() > MAX_OBJECT_BYTES || delta_depth > MAX_DELTA_DEPTH {
        return Err(GitGraphError::PayloadTooLarge);
    }
    let next_resolved_bytes = state
        .payload_bytes
        .checked_add(payload.len())
        .filter(|bytes| *bytes <= MAX_RESOLVED_BYTES)
        .ok_or(GitGraphError::PayloadTooLarge)?;
    let object_id = compute_git_object_id(kind, format, &payload)?;
    if let Some(existing_index) = state.by_id.get(&object_id).copied() {
        let existing = state.objects[existing_index]
            .as_ref()
            .ok_or(GitGraphError::InvalidObject)?;
        if existing.kind != kind || existing.payload != payload {
            return Err(GitGraphError::DigestMismatch);
        }
    } else {
        state.by_id.insert(object_id, index);
    }
    state.objects[index] = Some(ResolvedObject {
        kind,
        payload,
        delta_depth,
    });
    state.payload_bytes = next_resolved_bytes;
    Ok(())
}

fn object_id_for(
    object: &ResolvedObject,
    format: GitObjectFormat,
) -> Result<String, GitGraphError> {
    compute_git_object_id(object.kind, format, &object.payload)
}

fn parse_entry_header(
    pack: &[u8],
    cursor: &mut usize,
    end: usize,
) -> Result<(EntryType, usize), GitGraphError> {
    let first = *pack
        .get(*cursor)
        .filter(|_| *cursor < end)
        .ok_or(GitGraphError::InvalidObject)?;
    *cursor += 1;
    let kind = (first >> 4) & 0x07;
    let mut size = (first & 0x0f) as usize;
    let mut shift = 4u32;
    let mut byte = first;
    while byte & 0x80 != 0 {
        byte = *pack
            .get(*cursor)
            .filter(|_| *cursor < end)
            .ok_or(GitGraphError::InvalidObject)?;
        *cursor += 1;
        let part = (byte & 0x7f) as usize;
        if shift >= usize::BITS || part > (usize::MAX >> shift) {
            return Err(GitGraphError::PayloadTooLarge);
        }
        size = size
            .checked_add(part << shift)
            .ok_or(GitGraphError::PayloadTooLarge)?;
        shift += 7;
    }
    let kind = match kind {
        1 => EntryType::Commit,
        2 => EntryType::Tree,
        3 => EntryType::Blob,
        4 => EntryType::Tag,
        6 => EntryType::OfsDelta,
        7 => EntryType::RefDelta,
        _ => return Err(GitGraphError::InvalidObject),
    };
    Ok((kind, size))
}

fn parse_ofs_distance(pack: &[u8], cursor: &mut usize, end: usize) -> Result<usize, GitGraphError> {
    let mut byte = *pack
        .get(*cursor)
        .filter(|_| *cursor < end)
        .ok_or(GitGraphError::InvalidObject)?;
    *cursor += 1;
    let mut distance = (byte & 0x7f) as usize;
    while byte & 0x80 != 0 {
        byte = *pack
            .get(*cursor)
            .filter(|_| *cursor < end)
            .ok_or(GitGraphError::InvalidObject)?;
        *cursor += 1;
        distance = distance
            .checked_add(1)
            .and_then(|v| v.checked_mul(128))
            .and_then(|v| v.checked_add((byte & 0x7f) as usize))
            .ok_or(GitGraphError::InvalidObject)?;
    }
    Ok(distance)
}

fn decompress_entry(
    pack: &[u8],
    cursor: &mut usize,
    end: usize,
    expected_size: usize,
) -> Result<Vec<u8>, GitGraphError> {
    let mut decoder = Decompress::new(true);
    let mut out = Vec::with_capacity(expected_size.min(MAX_OBJECT_BYTES));
    let mut chunk = [0u8; IO_CHUNK];
    loop {
        let before_in = decoder.total_in();
        let before_out = decoder.total_out();
        let status = decoder
            .decompress(&pack[*cursor..end], &mut chunk, FlushDecompress::None)
            .map_err(|_| GitGraphError::InvalidObject)?;
        let used = (decoder.total_in() - before_in) as usize;
        let produced = (decoder.total_out() - before_out) as usize;
        if cursor.saturating_add(used) > end || out.len().saturating_add(produced) > expected_size {
            return Err(GitGraphError::InvalidObject);
        }
        *cursor += used;
        out.extend_from_slice(&chunk[..produced]);
        if status == Status::StreamEnd {
            break;
        }
        if used == 0 && produced == 0 {
            return Err(GitGraphError::InvalidObject);
        }
    }
    if out.len() != expected_size {
        return Err(GitGraphError::InvalidObject);
    }
    Ok(out)
}

fn apply_delta(
    base: &ResolvedObject,
    delta: &[u8],
) -> Result<(GitObjectKind, Vec<u8>, u8), GitGraphError> {
    let depth = base
        .delta_depth
        .checked_add(1)
        .ok_or(GitGraphError::InvalidObject)?;
    if depth > MAX_DELTA_DEPTH {
        return Err(GitGraphError::Capacity);
    }
    let mut cursor = 0;
    let source_size = read_delta_varint(delta, &mut cursor)?;
    let target_size = read_delta_varint(delta, &mut cursor)?;
    if source_size != base.payload.len() || target_size > MAX_OBJECT_BYTES {
        return Err(GitGraphError::InvalidObject);
    }
    let mut output = Vec::with_capacity(target_size);
    while cursor < delta.len() {
        let command = delta[cursor];
        cursor += 1;
        if command & 0x80 != 0 {
            let mut offset = 0usize;
            let mut size = 0usize;
            for (mask, shift) in [(0x01, 0), (0x02, 8), (0x04, 16), (0x08, 24)] {
                if command & mask != 0 {
                    offset |= (read_delta_byte(delta, &mut cursor)? as usize) << shift;
                }
            }
            for (mask, shift) in [(0x10, 0), (0x20, 8), (0x40, 16)] {
                if command & mask != 0 {
                    size |= (read_delta_byte(delta, &mut cursor)? as usize) << shift;
                }
            }
            if size == 0 {
                size = 0x10000;
            }
            let end = offset
                .checked_add(size)
                .ok_or(GitGraphError::InvalidObject)?;
            if end > base.payload.len() || output.len().saturating_add(size) > target_size {
                return Err(GitGraphError::InvalidObject);
            }
            output.extend_from_slice(&base.payload[offset..end]);
        } else if command != 0 {
            let length = command as usize;
            let end = cursor
                .checked_add(length)
                .ok_or(GitGraphError::InvalidObject)?;
            if end > delta.len() || output.len().saturating_add(length) > target_size {
                return Err(GitGraphError::InvalidObject);
            }
            output.extend_from_slice(&delta[cursor..end]);
            cursor = end;
        } else {
            return Err(GitGraphError::InvalidObject);
        }
    }
    if output.len() != target_size {
        return Err(GitGraphError::InvalidObject);
    }
    Ok((base.kind, output, depth))
}

fn read_delta_byte(input: &[u8], cursor: &mut usize) -> Result<u8, GitGraphError> {
    let byte = *input.get(*cursor).ok_or(GitGraphError::InvalidObject)?;
    *cursor += 1;
    Ok(byte)
}

fn read_delta_varint(input: &[u8], cursor: &mut usize) -> Result<usize, GitGraphError> {
    let mut value = 0usize;
    let mut shift = 0u32;
    loop {
        let byte = read_delta_byte(input, cursor)?;
        let part = (byte & 0x7f) as usize;
        if shift >= usize::BITS || part > (usize::MAX >> shift) {
            return Err(GitGraphError::PayloadTooLarge);
        }
        value = value
            .checked_add(part << shift)
            .ok_or(GitGraphError::PayloadTooLarge)?;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
    }
}

fn hash_bytes(format: GitObjectFormat, bytes: &[u8]) -> Vec<u8> {
    match format {
        GitObjectFormat::Sha1 => Sha1::digest(bytes).to_vec(),
        GitObjectFormat::Sha256 => Sha256::digest(bytes).to_vec(),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn temp_dir() -> PathBuf {
        let sequence = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("ozma-git-pack-{}-{sequence}", std::process::id()));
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
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
            Err(error) => panic!("failed to launch git: {error}"),
        };
        child.stdin.take().unwrap().write_all(input).unwrap();
        let output = child.wait_with_output().unwrap();
        output.status.success().then_some(output.stdout)
    }

    fn make_git_pack(format: GitObjectFormat, use_ofs_delta: bool) -> Option<Vec<u8>> {
        let root = temp_dir();
        let mut init = Command::new("git");
        init.arg("init").arg("--quiet");
        if format == GitObjectFormat::Sha256 {
            init.arg("--object-format=sha256");
        }
        let result = init.arg(&root).output().unwrap();
        if !result.status.success() {
            fs::remove_dir_all(root).unwrap();
            return None;
        }
        assert!(git(&root, &["config", "user.name", "Ozma Test"], b"").is_some());
        assert!(git(
            &root,
            &["config", "user.email", "ozma@example.invalid"],
            b""
        )
        .is_some());

        let work = root.join("file.txt");
        for revision in 0..8u8 {
            // Similar sizeable blobs encourage Git to encode delta entries.
            let mut contents = vec![b'a'; 32 * 1024];
            for index in (revision as usize * 137..contents.len()).step_by(4093) {
                contents[index] = b'b' + revision;
            }
            fs::write(&work, contents).unwrap();
            assert!(git(&root, &["add", "file.txt"], b"").is_some());
            assert!(git(&root, &["commit", "--quiet", "-m", "revision"], b"").is_some());
        }
        let ofs = if use_ofs_delta { "true" } else { "false" };
        assert!(git(&root, &["config", "repack.useDeltaBaseOffset", ofs], b"").is_some());
        assert!(git(&root, &["repack", "-adf", "--depth=20", "--window=20"], b"").is_some());
        let pack_dir = root.join(".git/objects/pack");
        let pack_path = fs::read_dir(pack_dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|path| path.extension().is_some_and(|ext| ext == "pack"))
            .unwrap();
        let pack = fs::read(pack_path).unwrap();
        fs::remove_dir_all(root).unwrap();
        Some(pack)
    }

    #[test]
    fn reads_git_generated_sha1_and_sha256_packs_with_both_delta_kinds() {
        if Command::new("git").arg("--version").output().is_err() {
            return;
        }
        for format in [GitObjectFormat::Sha1, GitObjectFormat::Sha256] {
            for use_ofs_delta in [true, false] {
                let Some(pack) = make_git_pack(format, use_ofs_delta) else {
                    if format == GitObjectFormat::Sha256 {
                        continue;
                    }
                    panic!("Git failed to generate SHA-1 pack");
                };
                let (objects, stats) = parse_git_pack(&pack, format).unwrap();
                assert!(objects.len() >= 8);
                assert!(stats.ordinary_objects > 0);
                if use_ofs_delta {
                    assert!(
                        stats.ofs_delta_objects > 0,
                        "Git pack had no OFS_DELTA entries"
                    );
                } else {
                    assert!(
                        stats.ref_delta_objects > 0,
                        "Git pack had no REF_DELTA entries"
                    );
                }
                for object in objects {
                    assert_eq!(
                        compute_git_object_id(object.kind, format, &object.payload).unwrap(),
                        object.object_id
                    );
                }
            }
        }
    }

    #[test]
    fn aggregate_resolved_payload_budget_caps_duplicate_and_delta_expansion() {
        fn append_varint(output: &mut Vec<u8>, mut value: usize) {
            while value >= 0x80 {
                output.push((value as u8) | 0x80);
                value >>= 7;
            }
            output.push(value as u8);
        }

        let mut delta = Vec::new();
        append_varint(&mut delta, MAX_OBJECT_BYTES);
        append_varint(&mut delta, MAX_OBJECT_BYTES);
        // Git's zero copy-size encoding means 64 KiB. Repeating it recreates
        // the full four-MiB base from a compact delta instruction stream.
        for _ in 0..(MAX_OBJECT_BYTES / 65_536) {
            delta.extend_from_slice(&[0x90, 0]);
        }
        let mut pending = Vec::with_capacity(MAX_RESOLVED_BYTES / MAX_OBJECT_BYTES + 1);
        pending.push(PendingObject {
            pack_offset: 12,
            entry_type: EntryType::Blob,
            base: None,
            payload: vec![0x5a; MAX_OBJECT_BYTES],
        });
        for index in 0..(MAX_RESOLVED_BYTES / MAX_OBJECT_BYTES) {
            pending.push(PendingObject {
                pack_offset: 13 + index,
                entry_type: EntryType::OfsDelta,
                base: Some(PendingBase::Ofs(12)),
                payload: delta.clone(),
            });
        }
        assert_eq!(
            resolve_objects(pending, GitObjectFormat::Sha1),
            Err(GitGraphError::PayloadTooLarge)
        );
    }

    #[test]
    fn ingests_verified_packs_as_git_readable_loose_objects() {
        use crate::git_loose_object::{GitLooseObjectStore, GitPackIngestError};

        if Command::new("git").arg("--version").output().is_err() {
            return;
        }
        for format in [GitObjectFormat::Sha1, GitObjectFormat::Sha256] {
            let Some(pack) = make_git_pack(format, true) else {
                if format == GitObjectFormat::Sha256 {
                    continue;
                }
                panic!("Git failed to generate SHA-1 pack");
            };
            let repo = temp_dir();
            let mut init = Command::new("git");
            init.args(["init", "--quiet"]);
            if format == GitObjectFormat::Sha256 {
                init.arg("--object-format=sha256");
            }
            assert!(init.arg(&repo).output().unwrap().status.success());
            let objects = repo.join(".git/objects");
            let store = GitLooseObjectStore::new(&objects, format).unwrap();
            let ids = store.ingest_pack(&pack).unwrap();
            assert!(!ids.is_empty());
            for object_id in &ids {
                let object_type = git(&repo, &["cat-file", "-t", object_id], b"").unwrap();
                assert!(matches!(
                    object_type.as_slice(),
                    b"blob\n" | b"tree\n" | b"commit\n" | b"tag\n"
                ));
                let object_path = objects.join(&object_id[..2]).join(&object_id[2..]);
                assert!(object_path.is_file());
            }

            let truncated = &pack[..pack.len() - 1];
            assert!(matches!(
                store.ingest_pack(truncated),
                Err(GitPackIngestError::InvalidPack(
                    GitGraphError::DigestMismatch
                ))
            ));
            fs::remove_dir_all(repo).unwrap();
        }
    }

    #[test]
    fn rolls_back_published_prefix_after_later_object_write_error() {
        use crate::git_loose_object::{GitLooseObjectStore, GitPackIngestError};

        let Some(pack) = make_git_pack(GitObjectFormat::Sha1, true) else {
            return;
        };
        let (objects, _) = parse_git_pack(&pack, GitObjectFormat::Sha1).unwrap();
        assert!(objects.len() >= 2);
        let repo = temp_dir();
        assert!(Command::new("git")
            .args(["init", "--quiet"])
            .arg(&repo)
            .output()
            .unwrap()
            .status
            .success());
        let object_dir = repo.join(".git/objects");
        let store = GitLooseObjectStore::new(&object_dir, GitObjectFormat::Sha1).unwrap();
        let mut writes = 0;
        let error = store
            .ingest_pack_with_writer(&pack, |store, object| {
                writes += 1;
                if writes == 2 {
                    return Err(GitGraphError::Io("injected object write failure".into()));
                }
                store.write_pack_object(object)
            })
            .unwrap_err();
        assert!(matches!(
            error,
            GitPackIngestError::PartialWrite {
                unconfirmed_object_ids,
                failed_object_id,
                source: GitGraphError::Io(_),
            } if unconfirmed_object_ids.is_empty() && failed_object_id == objects[1].object_id
        ));
        assert!(!object_dir
            .join(&objects[0].object_id[..2])
            .join(&objects[0].object_id[2..])
            .exists());
        fs::remove_dir_all(repo).unwrap();
    }

    #[test]
    fn preflights_bad_existing_object_before_publishing_pack_prefix() {
        use crate::git_loose_object::{GitLooseObjectStore, GitPackIngestError};

        let Some(pack) = make_git_pack(GitObjectFormat::Sha1, true) else {
            return;
        };
        let (objects, _) = parse_git_pack(&pack, GitObjectFormat::Sha1).unwrap();
        assert!(objects.len() >= 2);
        let repo = temp_dir();
        assert!(Command::new("git")
            .args(["init", "--quiet"])
            .arg(&repo)
            .output()
            .unwrap()
            .status
            .success());
        let object_dir = repo.join(".git/objects");
        let blocked = &objects[1].object_id;
        let blocked_path = object_dir.join(&blocked[..2]).join(&blocked[2..]);
        fs::create_dir_all(blocked_path.parent().unwrap()).unwrap();
        fs::write(&blocked_path, b"not a valid loose object").unwrap();

        let store = GitLooseObjectStore::new(&object_dir, GitObjectFormat::Sha1).unwrap();
        let error = store.ingest_pack(&pack).unwrap_err();
        assert!(matches!(error, GitPackIngestError::InvalidPack(_)));
        assert!(!object_dir
            .join(&objects[0].object_id[..2])
            .join(&objects[0].object_id[2..])
            .exists());
        assert_eq!(
            fs::read(&blocked_path).unwrap(),
            b"not a valid loose object"
        );
        fs::remove_dir_all(repo).unwrap();
    }

    #[test]
    fn rejects_corrupt_truncated_and_unsupported_packs() {
        let Some(pack) = make_git_pack(GitObjectFormat::Sha1, true) else {
            return;
        };
        assert_eq!(
            parse_git_pack(&pack[..pack.len() - 1], GitObjectFormat::Sha1).unwrap_err(),
            GitGraphError::DigestMismatch
        );
        let mut corrupt = pack.clone();
        corrupt[4..8].copy_from_slice(&99u32.to_be_bytes());
        assert_eq!(
            parse_git_pack(&corrupt, GitObjectFormat::Sha1).unwrap_err(),
            GitGraphError::InvalidObject
        );
        let mut unsupported = pack;
        unsupported[4..8].copy_from_slice(&4u32.to_be_bytes());
        let checksum = Sha1::digest(&unsupported[..unsupported.len() - 20]);
        let end = unsupported.len();
        unsupported[end - 20..].copy_from_slice(&checksum);
        assert_eq!(
            parse_git_pack(&unsupported, GitObjectFormat::Sha1).unwrap_err(),
            GitGraphError::InvalidObject
        );
    }
}
