//! Bounded owner-scoped durable log tails and exports.
//!
//! This local provider persists structured payload bytes and append receipts
//! with a private single-writer journal. Retention gaps are explicit. It is a
//! local process-crash model, not a runtime system-log collector, remote audit
//! acknowledgement service, power-loss qualification, or authorization
//! boundary; callers must supply the owner from trusted policy.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const FORMAT: u32 = 2;
const LEGACY_FORMAT: u32 = 1;
const MAX_STATE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_STREAMS: usize = 256;
const MAX_TOTAL_RECORDS: usize = 4096;
const MAX_RECEIPTS: usize = 4096;
const MAX_RETENTION_PER_STREAM: usize = 256;
const MAX_PAGE: usize = 128;
const MAX_RECORD_BYTES: usize = 16 * 1024;
const MAX_ID_BYTES: usize = 128;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogStoreError {
    Io(String),
    Invalid(&'static str),
    CorruptState,
    Locked,
    RequestIdConflict,
    ReceiptCapacity,
    StreamCapacity,
    RecordCapacity,
    InvalidCursor,
}

impl From<io::Error> for LogStoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogRecord {
    pub sequence: u64,
    pub digest: String,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogAppendReceipt {
    pub sequence: u64,
    pub digest: String,
    pub replayed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogPage {
    pub first_available_sequence: u64,
    pub latest_sequence: u64,
    /// Sequence of the last returned record, or the supplied cursor when empty.
    pub next_sequence: u64,
    pub has_gap: bool,
    pub has_more: bool,
    pub entries: Vec<LogRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogExport {
    pub stream: String,
    pub first_available_sequence: u64,
    pub latest_sequence: u64,
    pub next_sequence: u64,
    pub has_gap: bool,
    pub has_more: bool,
    pub records: usize,
    pub sha256: String,
    #[serde(with = "ndjson_text")]
    pub ndjson: Vec<u8>,
}

mod ndjson_text {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let text = std::str::from_utf8(bytes).map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(text)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let text = String::deserialize(deserializer)?;
        Ok(text.into_bytes())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Persisted {
    format: u32,
    retention_per_stream: usize,
    streams: Vec<StreamState>,
    receipts: Vec<ReceiptRecord>,
    #[serde(default)]
    sequenced_receipts: Vec<SequencedReceiptRecord>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedV1 {
    format: u32,
    retention_per_stream: usize,
    streams: Vec<StreamState>,
    receipts: Vec<ReceiptRecord>,
}

#[derive(Debug, Clone, Deserialize)]
struct PersistedFormat {
    format: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamState {
    owner: String,
    stream: String,
    next_sequence: u64,
    first_available_sequence: u64,
    records: Vec<LogRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptRecord {
    owner: String,
    stream: String,
    request_id: String,
    fingerprint: String,
    receipt: StoredAppendReceipt,
}

/// The latest v2 receipt for a single owner/stream. Unlike legacy request
/// receipts, this can be discarded when the stream advances because stale
/// expected-sequence values are rejected against the stream's durable head.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SequencedReceiptRecord {
    owner: String,
    stream: String,
    request_id: String,
    expected_previous_sequence: u64,
    fingerprint: String,
    receipt: StoredAppendReceipt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredAppendReceipt {
    sequence: u64,
    digest: String,
}

/// One private single-writer log collection with bounded per-stream retention.
#[derive(Debug)]
pub struct LocalLogStore {
    root: PathBuf,
    state: Persisted,
    _lock: File,
}

impl LocalLogStore {
    /// Open the collection with a fixed per-stream retention count. Reopening
    /// under a different policy is rejected so it cannot silently rewrite the
    /// declared retention boundary.
    pub fn open(
        root: impl AsRef<Path>,
        retention_per_stream: usize,
    ) -> Result<Self, LogStoreError> {
        if retention_per_stream == 0 || retention_per_stream > MAX_RETENTION_PER_STREAM {
            return Err(LogStoreError::Invalid("log retention limit"));
        }
        let root = root.as_ref();
        match fs::symlink_metadata(root) {
            Ok(metadata)
                if !metadata.is_dir()
                    || metadata.file_type().is_symlink()
                    || metadata.uid() != unsafe { libc::geteuid() }
                    || metadata.mode() & 0o077 != 0 =>
            {
                return Err(LogStoreError::Invalid(
                    "log store root must be an owned private directory",
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(root)?;
                fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
            }
            Err(error) => return Err(error.into()),
        }
        let metadata = fs::symlink_metadata(root)?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
        {
            return Err(LogStoreError::Invalid(
                "log store root must be an owned private directory",
            ));
        }
        let root = fs::canonicalize(root)?;
        let lock_path = root.join("writer.lock");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(lock_path)?;
        let lock_metadata = lock.metadata()?;
        if !lock_metadata.is_file()
            || lock_metadata.uid() != unsafe { libc::geteuid() }
            || lock_metadata.mode() & 0o077 != 0
        {
            return Err(LogStoreError::Invalid("log writer lock must be private"));
        }
        // SAFETY: the descriptor remains live for the lifetime of this store.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(LogStoreError::Locked);
        }

        let state_path = root.join("logs-v1.json");
        let state = match read_private_file_optional(&state_path, MAX_STATE_BYTES)? {
            Some(bytes) => {
                let version: PersistedFormat =
                    serde_json::from_slice(&bytes).map_err(|_| LogStoreError::CorruptState)?;
                let state = match version.format {
                    LEGACY_FORMAT => {
                        let legacy: PersistedV1 = serde_json::from_slice(&bytes)
                            .map_err(|_| LogStoreError::CorruptState)?;
                        if legacy.format != LEGACY_FORMAT {
                            return Err(LogStoreError::CorruptState);
                        }
                        Persisted {
                            format: FORMAT,
                            retention_per_stream: legacy.retention_per_stream,
                            streams: legacy.streams,
                            receipts: legacy.receipts,
                            sequenced_receipts: Vec::new(),
                        }
                    }
                    FORMAT => {
                        serde_json::from_slice(&bytes).map_err(|_| LogStoreError::CorruptState)?
                    }
                    _ => return Err(LogStoreError::CorruptState),
                };
                validate_state(&state)?;
                if state.retention_per_stream != retention_per_stream {
                    return Err(LogStoreError::Invalid("log retention policy changed"));
                }
                state
            }
            None => Persisted {
                format: FORMAT,
                retention_per_stream,
                streams: Vec::new(),
                receipts: Vec::new(),
                sequenced_receipts: Vec::new(),
            },
        };

        Ok(Self {
            root,
            state,
            _lock: lock,
        })
    }

    /// Append opaque structured-event bytes to one owner/stream scope. Exact
    /// request retries return their original sequence; changed reuse is denied.
    pub fn append(
        &mut self,
        owner: &str,
        stream: &str,
        request_id: &str,
        payload: &[u8],
    ) -> Result<LogAppendReceipt, LogStoreError> {
        validate_id(owner, "owner")?;
        validate_id(stream, "stream")?;
        validate_id(request_id, "request id")?;
        if payload.len() > MAX_RECORD_BYTES {
            return Err(LogStoreError::Invalid("log record exceeds byte limit"));
        }
        let digest = hex(&Sha256::digest(payload));
        let fingerprint = fingerprint(owner, stream, request_id, &digest, payload.len());
        if let Some(record) = self.state.receipts.iter().find(|record| {
            record.owner == owner && record.stream == stream && record.request_id == request_id
        }) {
            if record.fingerprint != fingerprint {
                return Err(LogStoreError::RequestIdConflict);
            }
            return Ok(LogAppendReceipt {
                sequence: record.receipt.sequence,
                digest: record.receipt.digest.clone(),
                replayed: true,
            });
        }
        if self.state.receipts.len() >= MAX_RECEIPTS {
            return Err(LogStoreError::ReceiptCapacity);
        }

        let mut next = self.state.clone();
        let stream_index = next
            .streams
            .iter()
            .position(|record| record.owner == owner && record.stream == stream);
        let index = match stream_index {
            Some(index) => index,
            None => {
                if next.streams.len() >= MAX_STREAMS {
                    return Err(LogStoreError::StreamCapacity);
                }
                next.streams.push(StreamState {
                    owner: owner.to_owned(),
                    stream: stream.to_owned(),
                    next_sequence: 1,
                    first_available_sequence: 1,
                    records: Vec::new(),
                });
                next.streams.len() - 1
            }
        };
        let entry = &mut next.streams[index];
        let sequence = entry.next_sequence;
        entry.next_sequence = sequence
            .checked_add(1)
            .ok_or(LogStoreError::RecordCapacity)?;
        entry.records.push(LogRecord {
            sequence,
            digest: digest.clone(),
            payload: payload.to_vec(),
        });
        if entry.records.len() > next.retention_per_stream {
            let remove = entry.records.len() - next.retention_per_stream;
            entry.records.drain(..remove);
        }
        entry.first_available_sequence = entry
            .records
            .first()
            .map(|record| record.sequence)
            .unwrap_or(entry.next_sequence);
        if total_records(&next) > MAX_TOTAL_RECORDS {
            return Err(LogStoreError::RecordCapacity);
        }
        next.receipts.push(ReceiptRecord {
            owner: owner.to_owned(),
            stream: stream.to_owned(),
            request_id: request_id.to_owned(),
            fingerprint,
            receipt: StoredAppendReceipt {
                sequence,
                digest: digest.clone(),
            },
        });
        self.persist(next)?;
        Ok(LogAppendReceipt {
            sequence,
            digest,
            replayed: false,
        })
    }

    /// Append one record using a caller-held stream head as a compare-and-swap
    /// token. Only the most recent sequenced receipt is retained for each
    /// owner/stream: exact retries replay while the stream head has not moved;
    /// older or future tokens conflict and never append a duplicate.
    pub fn append_sequenced(
        &mut self,
        owner: &str,
        stream: &str,
        request_id: &str,
        expected_previous_sequence: u64,
        payload: &[u8],
    ) -> Result<LogAppendReceipt, LogStoreError> {
        validate_id(owner, "owner")?;
        validate_id(stream, "stream")?;
        validate_id(request_id, "request id")?;
        if payload.len() > MAX_RECORD_BYTES {
            return Err(LogStoreError::Invalid("log record exceeds byte limit"));
        }

        let stream_index = self
            .state
            .streams
            .iter()
            .position(|record| record.owner == owner && record.stream == stream);
        let current_head = stream_index
            .map(|index| self.state.streams[index].next_sequence - 1)
            .unwrap_or(0);
        let digest = hex(&Sha256::digest(payload));
        let receipt_fingerprint = sequenced_fingerprint(
            owner,
            stream,
            request_id,
            expected_previous_sequence,
            &digest,
            payload.len(),
        );

        if expected_previous_sequence.checked_add(1) == Some(current_head) {
            let receipt = self
                .state
                .sequenced_receipts
                .iter()
                .find(|record| record.owner == owner && record.stream == stream);
            if let Some(receipt) = receipt {
                if receipt.request_id == request_id
                    && receipt.expected_previous_sequence == expected_previous_sequence
                    && receipt.fingerprint == receipt_fingerprint
                {
                    return Ok(LogAppendReceipt {
                        sequence: receipt.receipt.sequence,
                        digest: receipt.receipt.digest.clone(),
                        replayed: true,
                    });
                }
            }
            return Err(LogStoreError::RequestIdConflict);
        }
        if expected_previous_sequence != current_head {
            return Err(LogStoreError::RequestIdConflict);
        }
        if self.state.sequenced_receipts.iter().any(|receipt| {
            receipt.owner == owner && receipt.stream == stream && receipt.request_id == request_id
        }) {
            return Err(LogStoreError::RequestIdConflict);
        }

        let sequence = current_head
            .checked_add(1)
            .ok_or(LogStoreError::RecordCapacity)?;
        let mut next = self.state.clone();
        let index = match stream_index {
            Some(index) => index,
            None => {
                if next.streams.len() >= MAX_STREAMS {
                    return Err(LogStoreError::StreamCapacity);
                }
                next.streams.push(StreamState {
                    owner: owner.to_owned(),
                    stream: stream.to_owned(),
                    next_sequence: 1,
                    first_available_sequence: 1,
                    records: Vec::new(),
                });
                next.streams.len() - 1
            }
        };
        let entry = &mut next.streams[index];
        entry.next_sequence = sequence
            .checked_add(1)
            .ok_or(LogStoreError::RecordCapacity)?;
        entry.records.push(LogRecord {
            sequence,
            digest: digest.clone(),
            payload: payload.to_vec(),
        });
        if entry.records.len() > next.retention_per_stream {
            let remove = entry.records.len() - next.retention_per_stream;
            entry.records.drain(..remove);
        }
        entry.first_available_sequence = entry
            .records
            .first()
            .map(|record| record.sequence)
            .unwrap_or(entry.next_sequence);
        if total_records(&next) > MAX_TOTAL_RECORDS {
            return Err(LogStoreError::RecordCapacity);
        }

        next.sequenced_receipts
            .retain(|receipt| receipt.owner != owner || receipt.stream != stream);
        next.sequenced_receipts.push(SequencedReceiptRecord {
            owner: owner.to_owned(),
            stream: stream.to_owned(),
            request_id: request_id.to_owned(),
            expected_previous_sequence,
            fingerprint: receipt_fingerprint,
            receipt: StoredAppendReceipt {
                sequence,
                digest: digest.clone(),
            },
        });
        self.persist(next)?;
        Ok(LogAppendReceipt {
            sequence,
            digest,
            replayed: false,
        })
    }

    /// Return the latest sequence for an append-authorized stream. An
    /// uncreated stream has head zero.
    pub fn append_head(&self, owner: &str, stream: &str) -> Result<u64, LogStoreError> {
        validate_id(owner, "owner")?;
        validate_id(stream, "stream")?;
        Ok(self
            .state
            .streams
            .iter()
            .find(|record| record.owner == owner && record.stream == stream)
            .map(|record| record.next_sequence - 1)
            .unwrap_or(0))
    }

    /// Tail one owner-scoped stream. A cursor older than retained history
    /// returns the oldest available records with `has_gap = true`.
    pub fn tail(
        &self,
        owner: &str,
        stream: &str,
        after_sequence: u64,
        limit: usize,
    ) -> Result<LogPage, LogStoreError> {
        validate_id(owner, "owner")?;
        validate_id(stream, "stream")?;
        if limit == 0 || limit > MAX_PAGE {
            return Err(LogStoreError::Invalid("log tail page limit"));
        }
        let Some(source) = self
            .state
            .streams
            .iter()
            .find(|record| record.owner == owner && record.stream == stream)
        else {
            if after_sequence != 0 {
                return Err(LogStoreError::InvalidCursor);
            }
            return Ok(LogPage {
                first_available_sequence: 1,
                latest_sequence: 0,
                next_sequence: 0,
                has_gap: false,
                has_more: false,
                entries: Vec::new(),
            });
        };

        let latest_sequence = source.next_sequence - 1;
        if after_sequence > latest_sequence {
            return Err(LogStoreError::InvalidCursor);
        }
        let has_gap = after_sequence.saturating_add(1) < source.first_available_sequence;
        let effective_after = if has_gap {
            source.first_available_sequence - 1
        } else {
            after_sequence
        };
        let mut entries: Vec<_> = source
            .records
            .iter()
            .filter(|record| record.sequence > effective_after)
            .take(limit.saturating_add(1))
            .cloned()
            .collect();
        let has_more = entries.len() > limit;
        if has_more {
            entries.truncate(limit);
        }
        let next_sequence = entries
            .last()
            .map(|record| record.sequence)
            .unwrap_or(after_sequence);
        Ok(LogPage {
            first_available_sequence: source.first_available_sequence,
            latest_sequence,
            next_sequence,
            has_gap,
            has_more,
            entries,
        })
    }

    /// Export one bounded tail page as newline-delimited JSON and include a
    /// digest over the exact exported bytes.
    pub fn export_ndjson(
        &self,
        owner: &str,
        stream: &str,
        after_sequence: u64,
        limit: usize,
    ) -> Result<LogExport, LogStoreError> {
        let page = self.tail(owner, stream, after_sequence, limit)?;
        let mut ndjson = Vec::new();
        for record in &page.entries {
            serde_json::to_writer(&mut ndjson, record).map_err(|_| LogStoreError::CorruptState)?;
            ndjson.push(b'\n');
        }
        let sha256 = hex(&Sha256::digest(&ndjson));
        Ok(LogExport {
            stream: stream.to_owned(),
            first_available_sequence: page.first_available_sequence,
            latest_sequence: page.latest_sequence,
            next_sequence: page.next_sequence,
            has_gap: page.has_gap,
            has_more: page.has_more,
            records: page.entries.len(),
            sha256,
            ndjson,
        })
    }

    fn persist(&mut self, next: Persisted) -> Result<(), LogStoreError> {
        validate_state(&next)?;
        let bytes = serde_json::to_vec(&next).map_err(|_| LogStoreError::CorruptState)?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(LogStoreError::RecordCapacity);
        }
        let temporary = self.root.join(format!(
            ".logs-{}-{}.tmp",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, self.root.join("logs-v1.json"))?;
        File::open(&self.root)?.sync_all()?;
        self.state = next;
        Ok(())
    }
}

fn total_records(state: &Persisted) -> usize {
    state
        .streams
        .iter()
        .map(|stream| stream.records.len())
        .sum()
}

fn validate_id(value: &str, field: &'static str) -> Result<(), LogStoreError> {
    if value.is_empty()
        || value.len() > MAX_ID_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-:@".contains(&byte))
    {
        return Err(LogStoreError::Invalid(field));
    }
    Ok(())
}

fn validate_state(state: &Persisted) -> Result<(), LogStoreError> {
    if state.format != FORMAT
        || state.retention_per_stream == 0
        || state.retention_per_stream > MAX_RETENTION_PER_STREAM
        || state.streams.len() > MAX_STREAMS
        || state.receipts.len() > MAX_RECEIPTS
        || state.sequenced_receipts.len() > MAX_STREAMS
        || total_records(state) > MAX_TOTAL_RECORDS
    {
        return Err(LogStoreError::CorruptState);
    }
    let mut streams_by_key = std::collections::BTreeMap::new();
    for stream in &state.streams {
        validate_id(&stream.owner, "owner").map_err(|_| LogStoreError::CorruptState)?;
        validate_id(&stream.stream, "stream").map_err(|_| LogStoreError::CorruptState)?;
        if streams_by_key
            .insert((stream.owner.as_str(), stream.stream.as_str()), stream)
            .is_some()
            || stream.records.len() > state.retention_per_stream
            || stream.next_sequence == 0
        {
            return Err(LogStoreError::CorruptState);
        }
        let expected_first = stream
            .records
            .first()
            .map(|record| record.sequence)
            .unwrap_or(stream.next_sequence);
        if stream.first_available_sequence != expected_first {
            return Err(LogStoreError::CorruptState);
        }
        let mut expected_sequence = expected_first;
        for record in &stream.records {
            if record.sequence != expected_sequence
                || record.payload.len() > MAX_RECORD_BYTES
                || record.digest != hex(&Sha256::digest(&record.payload))
            {
                return Err(LogStoreError::CorruptState);
            }
            expected_sequence = expected_sequence
                .checked_add(1)
                .ok_or(LogStoreError::CorruptState)?;
        }
        if expected_sequence != stream.next_sequence {
            return Err(LogStoreError::CorruptState);
        }
    }
    let mut receipt_keys = std::collections::BTreeSet::new();
    for receipt in &state.receipts {
        validate_id(&receipt.owner, "owner").map_err(|_| LogStoreError::CorruptState)?;
        validate_id(&receipt.stream, "stream").map_err(|_| LogStoreError::CorruptState)?;
        validate_id(&receipt.request_id, "request id").map_err(|_| LogStoreError::CorruptState)?;
        if !receipt_keys.insert((
            receipt.owner.as_str(),
            receipt.stream.as_str(),
            receipt.request_id.as_str(),
        )) || !valid_digest(&receipt.fingerprint)
            || !valid_digest(&receipt.receipt.digest)
            || receipt.receipt.sequence == 0
        {
            return Err(LogStoreError::CorruptState);
        }
        let stream = streams_by_key
            .get(&(receipt.owner.as_str(), receipt.stream.as_str()))
            .ok_or(LogStoreError::CorruptState)?;
        if receipt.receipt.sequence >= stream.next_sequence
            || stream
                .records
                .iter()
                .find(|record| record.sequence == receipt.receipt.sequence)
                .is_some_and(|record| record.digest != receipt.receipt.digest)
        {
            return Err(LogStoreError::CorruptState);
        }
    }
    let mut sequenced_keys = std::collections::BTreeSet::new();
    for receipt in &state.sequenced_receipts {
        validate_id(&receipt.owner, "owner").map_err(|_| LogStoreError::CorruptState)?;
        validate_id(&receipt.stream, "stream").map_err(|_| LogStoreError::CorruptState)?;
        validate_id(&receipt.request_id, "request id").map_err(|_| LogStoreError::CorruptState)?;
        if !sequenced_keys.insert((receipt.owner.as_str(), receipt.stream.as_str()))
            || !valid_digest(&receipt.fingerprint)
            || !valid_digest(&receipt.receipt.digest)
            || receipt.expected_previous_sequence.checked_add(1) != Some(receipt.receipt.sequence)
        {
            return Err(LogStoreError::CorruptState);
        }
        let stream = streams_by_key
            .get(&(receipt.owner.as_str(), receipt.stream.as_str()))
            .ok_or(LogStoreError::CorruptState)?;
        if receipt.receipt.sequence != stream.next_sequence - 1
            || stream
                .records
                .iter()
                .find(|record| record.sequence == receipt.receipt.sequence)
                .is_none_or(|record| record.digest != receipt.receipt.digest)
        {
            return Err(LogStoreError::CorruptState);
        }
    }
    Ok(())
}

fn read_private_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, LogStoreError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(error.into()),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.len() > max_bytes
    {
        return Err(LogStoreError::CorruptState);
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    options
        .open(path)?
        .take(max_bytes + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(LogStoreError::CorruptState);
    }
    Ok(bytes)
}

fn read_private_file_optional(
    path: &Path,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, LogStoreError> {
    match fs::symlink_metadata(path) {
        Ok(_) => read_private_file(path, max_bytes).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn fingerprint(owner: &str, stream: &str, request_id: &str, digest: &str, len: usize) -> String {
    let mut hash = Sha256::new();
    for value in [
        owner.as_bytes(),
        stream.as_bytes(),
        request_id.as_bytes(),
        digest.as_bytes(),
    ] {
        hash.update((value.len() as u32).to_be_bytes());
        hash.update(value);
    }
    hash.update((len as u64).to_be_bytes());
    hex(&hash.finalize())
}

fn sequenced_fingerprint(
    owner: &str,
    stream: &str,
    request_id: &str,
    expected_previous_sequence: u64,
    digest: &str,
    len: usize,
) -> String {
    let mut hash = Sha256::new();
    for value in [
        owner.as_bytes(),
        stream.as_bytes(),
        request_id.as_bytes(),
        digest.as_bytes(),
    ] {
        hash.update((value.len() as u32).to_be_bytes());
        hash.update(value);
    }
    hash.update(expected_previous_sequence.to_be_bytes());
    hash.update((len as u64).to_be_bytes());
    hex(&hash.finalize())
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn temp_root(label: &str) -> PathBuf {
        let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "ozma-log-{label}-{}-{timestamp}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn open_after_fork(root: &Path, max_records: usize) -> Result<LocalLogStore, LogStoreError> {
        crate::test_support::retry_fork_inherited_lock(
            || LocalLogStore::open(root, max_records),
            |error| matches!(error, LogStoreError::Locked),
        )
    }

    #[test]
    fn tail_reports_retention_gap_and_export_is_digest_bound() {
        let root = temp_root("gap");
        let mut store = LocalLogStore::open(&root, 2).unwrap();
        for sequence in 0..4 {
            store
                .append(
                    "alice",
                    "audit",
                    &format!("req-{sequence}"),
                    format!("event-{sequence}").as_bytes(),
                )
                .unwrap();
        }
        let page = store.tail("alice", "audit", 0, 1).unwrap();
        assert!(page.has_gap);
        assert_eq!(page.first_available_sequence, 3);
        assert_eq!(page.entries[0].sequence, 3);
        assert!(page.has_more);
        let export = store.export_ndjson("alice", "audit", 2, 2).unwrap();
        assert_eq!(export.records, 2);
        assert_eq!(export.next_sequence, 4);
        assert_eq!(export.ndjson.last(), Some(&b'\n'));
        assert_eq!(hex(&Sha256::digest(&export.ndjson)), export.sha256);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn appends_replay_exactly_and_are_owner_and_stream_scoped_across_reopen() {
        let root = temp_root("replay-scope");
        let mut store = LocalLogStore::open(&root, 8).unwrap();
        let receipt = store.append("alice", "system", "r1", b"one").unwrap();
        assert!(!receipt.replayed);
        let replay = store.append("alice", "system", "r1", b"one").unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.sequence, receipt.sequence);
        assert_eq!(
            store
                .append("alice", "system", "r1", b"changed")
                .unwrap_err(),
            LogStoreError::RequestIdConflict
        );
        store.append("bob", "system", "r1", b"hidden").unwrap();
        drop(store);
        let store = open_after_fork(&root, 8).unwrap();
        let alice = store.tail("alice", "system", 0, 10).unwrap();
        assert_eq!(alice.entries.len(), 1);
        assert_eq!(alice.entries[0].payload, b"one");
        assert_eq!(
            store.tail("alice", "other", 0, 10).unwrap().entries.len(),
            0
        );
        assert_eq!(store.tail("bob", "system", 0, 10).unwrap().entries.len(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn sequenced_appends_replay_latest_and_reject_stale_future_or_mismatched_requests() {
        let root = temp_root("sequenced-replay");
        let mut store = LocalLogStore::open(&root, 8).unwrap();
        assert_eq!(store.append_head("alice", "system").unwrap(), 0);

        let first = store
            .append_sequenced("alice", "system", "v2-0", 0, b"same event")
            .unwrap();
        assert_eq!(first.sequence, 1);
        assert!(!first.replayed);
        let replay = store
            .append_sequenced("alice", "system", "v2-0", 0, b"same event")
            .unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.sequence, 1);
        assert_eq!(
            store.append_sequenced("alice", "system", "other-id", 0, b"same event"),
            Err(LogStoreError::RequestIdConflict)
        );
        assert_eq!(
            store.append_sequenced("alice", "system", "v2-0", 0, b"changed"),
            Err(LogStoreError::RequestIdConflict)
        );
        assert_eq!(
            store.append_sequenced("alice", "system", "v2-0", 1, b"same event"),
            Err(LogStoreError::RequestIdConflict)
        );

        // Identical payload bytes at a new expected sequence are a new event.
        let second = store
            .append_sequenced("alice", "system", "v2-1", 1, b"same event")
            .unwrap();
        assert_eq!(second.sequence, 2);
        assert!(!second.replayed);
        assert_eq!(store.append_head("alice", "system").unwrap(), 2);
        assert!(
            store
                .append_sequenced("alice", "system", "v2-1", 1, b"same event")
                .unwrap()
                .replayed
        );
        assert_eq!(
            store.append_sequenced("alice", "system", "v2-0", 0, b"same event"),
            Err(LogStoreError::RequestIdConflict)
        );
        assert_eq!(
            store.append_sequenced("alice", "system", "future", 9, b"same event"),
            Err(LogStoreError::RequestIdConflict)
        );
        assert_eq!(
            store
                .tail("alice", "system", 0, 8)
                .unwrap()
                .entries
                .iter()
                .map(|record| record.payload.as_slice())
                .collect::<Vec<_>>(),
            vec![b"same event".as_slice(), b"same event".as_slice()]
        );

        drop(store);
        let mut reopened = open_after_fork(&root, 8).unwrap();
        assert_eq!(reopened.append_head("alice", "system").unwrap(), 2);
        assert!(
            reopened
                .append_sequenced("alice", "system", "v2-1", 1, b"same event")
                .unwrap()
                .replayed
        );
        assert_eq!(
            reopened.append_sequenced("alice", "system", "v2-0", 0, b"same event"),
            Err(LogStoreError::RequestIdConflict)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn sequenced_log_provider_matches_shared_vector_across_reopen() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/sequenced-log-provider-v1.json"
        ))
        .unwrap();
        assert_eq!(vector["vector_version"], 1);
        let scope = &vector["scope"];
        let owner = scope["owner"].as_str().unwrap();
        let stream = scope["stream"].as_str().unwrap();
        let payload = |hex: &serde_json::Value| {
            hex.as_str()
                .unwrap()
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let root = temp_root("sequenced-shared-vector");
        let mut store = LocalLogStore::open(&root, 8).unwrap();
        assert_eq!(
            store.append_head(owner, stream).unwrap(),
            vector["initial_head"]
        );

        let first = &vector["first_append"];
        let first_receipt = store
            .append_sequenced(
                owner,
                stream,
                first["request_id"].as_str().unwrap(),
                first["expected_previous_sequence"].as_u64().unwrap(),
                &payload(&first["payload_hex"]),
            )
            .unwrap();
        assert_eq!(first_receipt.sequence, first["sequence"]);
        assert_eq!(first_receipt.replayed, first["replayed"]);

        let replay = &vector["first_exact_replay"];
        let replay_receipt = store
            .append_sequenced(
                owner,
                stream,
                replay["request_id"].as_str().unwrap(),
                replay["expected_previous_sequence"].as_u64().unwrap(),
                &payload(&replay["payload_hex"]),
            )
            .unwrap();
        assert_eq!(replay_receipt.sequence, replay["sequence"]);
        assert_eq!(replay_receipt.replayed, replay["replayed"]);

        let second = &vector["second_append"];
        let second_receipt = store
            .append_sequenced(
                owner,
                stream,
                second["request_id"].as_str().unwrap(),
                second["expected_previous_sequence"].as_u64().unwrap(),
                &payload(&second["payload_hex"]),
            )
            .unwrap();
        assert_eq!(second_receipt.sequence, second["sequence"]);
        assert_eq!(second_receipt.replayed, second["replayed"]);

        for denial in vector["denials"].as_array().unwrap() {
            assert_eq!(denial["result"], "conflict");
            assert_eq!(
                store.append_sequenced(
                    owner,
                    stream,
                    denial["request_id"].as_str().unwrap(),
                    denial["expected_previous_sequence"].as_u64().unwrap(),
                    &payload(&denial["payload_hex"]),
                ),
                Err(LogStoreError::RequestIdConflict)
            );
        }
        let page = store.tail(owner, stream, 0, 8).unwrap();
        assert_eq!(page.latest_sequence, vector["after_denials"]["head"]);
        let expected_payloads = vector["after_denials"]["payloads_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(payload)
            .collect::<Vec<_>>();
        assert_eq!(
            page.entries
                .iter()
                .map(|entry| entry.payload.clone())
                .collect::<Vec<_>>(),
            expected_payloads
        );

        drop(store);
        let mut reopened = LocalLogStore::open(&root, 8).unwrap();
        let durable = &vector["durable_reopen"];
        assert_eq!(
            reopened.append_head(owner, stream).unwrap(),
            durable["head"]
        );
        let latest = &durable["latest_replay"];
        let latest_receipt = reopened
            .append_sequenced(
                owner,
                stream,
                latest["request_id"].as_str().unwrap(),
                latest["expected_previous_sequence"].as_u64().unwrap(),
                &payload(&latest["payload_hex"]),
            )
            .unwrap();
        assert_eq!(latest_receipt.sequence, latest["sequence"]);
        assert_eq!(latest_receipt.replayed, latest["replayed"]);
        let reopened_page = reopened.tail(owner, stream, 0, 8).unwrap();
        assert_eq!(
            reopened_page
                .entries
                .iter()
                .map(|entry| entry.payload.clone())
                .collect::<Vec<_>>(),
            durable["payloads_hex"]
                .as_array()
                .unwrap()
                .iter()
                .map(payload)
                .collect::<Vec<_>>()
        );
        drop(reopened);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn sequenced_append_succeeds_past_legacy_cap_with_bounded_receipts() {
        let root = temp_root("sequenced-over-cap");
        let mut store = LocalLogStore::open(&root, 1).unwrap();
        let previous = MAX_RECEIPTS as u64;
        let digest = hex(&Sha256::digest(b"previous event"));
        store.state.streams.push(StreamState {
            owner: "alice".into(),
            stream: "system".into(),
            next_sequence: previous + 1,
            first_available_sequence: previous,
            records: vec![LogRecord {
                sequence: previous,
                digest: digest.clone(),
                payload: b"previous event".to_vec(),
            }],
        });
        let previous_id = format!("v2-{}", previous - 1);
        store.state.sequenced_receipts.push(SequencedReceiptRecord {
            owner: "alice".into(),
            stream: "system".into(),
            request_id: previous_id.clone(),
            expected_previous_sequence: previous - 1,
            fingerprint: sequenced_fingerprint(
                "alice",
                "system",
                &previous_id,
                previous - 1,
                &digest,
                b"previous event".len(),
            ),
            receipt: StoredAppendReceipt {
                sequence: previous,
                digest,
            },
        });
        store.persist(store.state.clone()).unwrap();
        drop(store);

        // This is the durable state after MAX_RECEIPTS unique sequenced
        // appends: the sequence is high but only one v2 receipt remains.
        let mut reopened = open_after_fork(&root, 1).unwrap();
        assert_eq!(reopened.append_head("alice", "system").unwrap(), previous);
        assert!(reopened.state.receipts.is_empty());
        assert_eq!(reopened.state.sequenced_receipts.len(), 1);
        let next = reopened
            .append_sequenced(
                "alice",
                "system",
                &format!("v2-{previous}"),
                previous,
                b"repeated event",
            )
            .unwrap();
        assert_eq!(next.sequence, previous + 1);
        assert!(!next.replayed);
        assert_eq!(reopened.state.sequenced_receipts.len(), 1);
        assert!(
            reopened
                .append_sequenced(
                    "alice",
                    "system",
                    &format!("v2-{previous}"),
                    previous,
                    b"repeated event",
                )
                .unwrap()
                .replayed
        );
        drop(reopened);

        let reopened = open_after_fork(&root, 1).unwrap();
        assert_eq!(
            reopened.append_head("alice", "system").unwrap(),
            previous + 1
        );
        assert_eq!(reopened.state.sequenced_receipts.len(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn v1_receipts_survive_sequenced_format_migration() {
        let root = temp_root("sequenced-migration");
        let mut store = LocalLogStore::open(&root, 4).unwrap();
        let legacy = store
            .append("alice", "system", "legacy-id", b"legacy")
            .unwrap();
        drop(store);

        // Recreate the exact v1 representation: the new sequenced field is
        // absent and the old legacy receipt remains in its original list.
        let state_path = root.join("logs-v1.json");
        let bytes = fs::read(&state_path).unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        value["format"] = serde_json::json!(LEGACY_FORMAT);
        value.as_object_mut().unwrap().remove("sequenced_receipts");
        fs::write(&state_path, serde_json::to_vec(&value).unwrap()).unwrap();
        fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600)).unwrap();

        let mut migrated = open_after_fork(&root, 4).unwrap();
        assert_eq!(migrated.state.format, FORMAT);
        assert_eq!(migrated.state.receipts.len(), 1);
        assert_eq!(
            migrated
                .append("alice", "system", "legacy-id", b"legacy")
                .unwrap()
                .sequence,
            legacy.sequence
        );
        assert!(migrated
            .append_sequenced("alice", "system", "v2-1", 1, b"new")
            .is_ok());
        drop(migrated);

        let mut reopened = open_after_fork(&root, 4).unwrap();
        assert_eq!(reopened.state.receipts.len(), 1);
        assert_eq!(reopened.state.sequenced_receipts.len(), 1);
        let legacy_replay = reopened
            .append("alice", "system", "legacy-id", b"legacy")
            .unwrap();
        assert!(legacy_replay.replayed);
        assert_eq!(legacy_replay.sequence, legacy.sequence);
        assert_eq!(
            reopened
                .state
                .receipts
                .iter()
                .find(|receipt| receipt.request_id == "legacy-id")
                .unwrap()
                .receipt
                .sequence,
            legacy.sequence
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_bad_limits_changed_retention_and_corrupt_state() {
        let root = temp_root("invalid");
        let mut store = LocalLogStore::open(&root, 1).unwrap();
        assert!(matches!(
            store.append("owner", "stream", "req", &vec![0; MAX_RECORD_BYTES + 1]),
            Err(LogStoreError::Invalid(_))
        ));
        assert!(matches!(
            store.tail("owner", "stream", 0, 0),
            Err(LogStoreError::Invalid(_))
        ));
        store.append("owner", "stream", "req", b"ok").unwrap();
        drop(store);
        assert!(matches!(
            open_after_fork(&root, 2),
            Err(LogStoreError::Invalid("log retention policy changed"))
        ));
        let path = root.join("logs-v1.json");
        fs::write(path, b"corrupt").unwrap();
        assert_eq!(
            open_after_fork(&root, 1).unwrap_err(),
            LogStoreError::CorruptState
        );
        fs::remove_dir_all(root).unwrap();
    }
}
