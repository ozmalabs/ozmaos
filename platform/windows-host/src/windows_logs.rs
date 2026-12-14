//! Bounded, authenticated Windows app log routes.
//!
//! The included memory backend is development-only and volatile. A service
//! without an explicitly installed backend returns `Unavailable`.

use super::{AuthorizedWindowsSession, PipeBrokerFault};
use ozmaos_broker_contracts::{AuthorizedRequestContext, BrokerRequest, Operation};
use ozmaos_session_contracts::{AppSessionContext, SessionLogLimits};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

pub const LOG_APPEND_CAPABILITY: &str = "org.ozma.log.append";
pub const LOG_READ_CAPABILITY: &str = "org.ozma.log.read";
const MAX_LOG_STREAM_BYTES: usize = 128;
const MAX_LOG_RECORD_BYTES: usize = 8 * 1024;
const MAX_LOG_PAGE: usize = 16;
const MAX_LOG_RESPONSE_BYTES: usize = super::MAX_BROKER_FRAME_BYTES - 512;
const MAX_LOG_APP_SCOPES: usize = 256;
const MAX_LOG_STREAMS: usize = 256;
const MAX_LOG_RECEIPTS: usize = 4096;
const MAX_LOG_RETENTION_PER_STREAM: usize = 256;
const MAX_LOG_BYTES_PER_MINUTE: usize = 1024 * 1024;
const MAX_LOG_RECORDS_PER_MINUTE: usize = 100;
const MAX_LOG_STORED_BYTES: usize = 16 * 1024 * 1024;
const RATE_WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowsLogLimits {
    pub max_record_bytes: usize,
    pub max_bytes_per_minute: usize,
    pub max_records_per_minute: usize,
    pub retention_per_stream: usize,
}

impl Default for WindowsLogLimits {
    fn default() -> Self {
        Self {
            max_record_bytes: MAX_LOG_RECORD_BYTES,
            max_bytes_per_minute: 1024 * 1024,
            max_records_per_minute: 100,
            retention_per_stream: 256,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WindowsLogRecord {
    pub sequence: u64,
    pub digest: String,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WindowsLogReceipt {
    pub sequence: u64,
    pub digest: String,
    pub replayed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WindowsLogPage {
    pub first_available_sequence: u64,
    pub latest_sequence: u64,
    pub next_sequence: u64,
    pub has_gap: bool,
    pub has_more: bool,
    pub dropped_records: u64,
    pub dropped_bytes: u64,
    pub entries: Vec<WindowsLogRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsLogExport {
    pub stream: String,
    pub first_available_sequence: u64,
    pub latest_sequence: u64,
    pub next_sequence: u64,
    pub has_gap: bool,
    pub has_more: bool,
    pub dropped_records: u64,
    pub dropped_bytes: u64,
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

    #[allow(dead_code)] // The response is serialized by production code; round-trip tests use this too.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let text = String::deserialize(deserializer)?;
        Ok(text.into_bytes())
    }
}

/// Host-owned log backend. Implementations must scope all methods by owner,
/// app instance and stream, and must apply rate/byte limits atomically with
/// append receipt publication.
pub trait WindowsLogBackend: Send {
    fn append(
        &mut self,
        owner: &str,
        app_instance: &str,
        stream: &str,
        request_id: &str,
        payload: &[u8],
        session_limits: SessionLogLimits,
    ) -> Result<WindowsLogReceipt, PipeBrokerFault>;

    fn append_sequenced(
        &mut self,
        _owner: &str,
        _app_instance: &str,
        _stream: &str,
        _request_id: &str,
        _expected_previous_sequence: u64,
        _payload: &[u8],
        _session_limits: SessionLogLimits,
    ) -> Result<WindowsLogReceipt, PipeBrokerFault> {
        Err(PipeBrokerFault::Unsupported)
    }

    fn append_head(
        &mut self,
        _owner: &str,
        _app_instance: &str,
        _stream: &str,
    ) -> Result<u64, PipeBrokerFault> {
        Err(PipeBrokerFault::Unsupported)
    }

    fn tail(
        &mut self,
        owner: &str,
        app_instance: &str,
        stream: &str,
        after_sequence: u64,
        limit: usize,
    ) -> Result<WindowsLogPage, PipeBrokerFault>;

    fn export(
        &mut self,
        owner: &str,
        app_instance: &str,
        stream: &str,
        after_sequence: u64,
        limit: usize,
    ) -> Result<WindowsLogExport, PipeBrokerFault>;
}

#[path = "windows_log_sqlite.rs"]
mod sqlite;
pub use sqlite::SqliteWindowsLogBackend;

#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableWindowsLogBackend;

impl WindowsLogBackend for UnavailableWindowsLogBackend {
    fn append(
        &mut self,
        _owner: &str,
        _app_instance: &str,
        _stream: &str,
        _request_id: &str,
        _payload: &[u8],
        _session_limits: SessionLogLimits,
    ) -> Result<WindowsLogReceipt, PipeBrokerFault> {
        Err(PipeBrokerFault::Unavailable)
    }

    fn tail(
        &mut self,
        _owner: &str,
        _app_instance: &str,
        _stream: &str,
        _after_sequence: u64,
        _limit: usize,
    ) -> Result<WindowsLogPage, PipeBrokerFault> {
        Err(PipeBrokerFault::Unavailable)
    }

    fn export(
        &mut self,
        _owner: &str,
        _app_instance: &str,
        _stream: &str,
        _after_sequence: u64,
        _limit: usize,
    ) -> Result<WindowsLogExport, PipeBrokerFault> {
        Err(PipeBrokerFault::Unavailable)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct AppKey(String, String);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct StreamKey(String, String, String);

#[derive(Debug, Clone)]
struct StoredReceipt {
    fingerprint: [u8; 32],
    receipt: WindowsLogReceipt,
}

#[derive(Debug, Clone)]
struct StoredSequencedReceipt {
    request_id: String,
    expected_previous_sequence: u64,
    fingerprint: [u8; 32],
    receipt: WindowsLogReceipt,
}

#[derive(Debug, Clone, Copy, Default)]
struct DropCounts {
    records: u64,
    bytes: u64,
}

#[derive(Debug, Clone)]
struct RateEntry {
    at: Instant,
    bytes: usize,
}

#[derive(Debug, Clone)]
struct StreamState {
    next_sequence: u64,
    first_available_sequence: u64,
    records: VecDeque<WindowsLogRecord>,
}

/// Bounded in-memory Windows log provider for development and conformance
/// tests. It makes no restart or power-loss durability claim.
#[derive(Debug)]
pub struct MemoryWindowsLogBackend {
    limits: WindowsLogLimits,
    streams: BTreeMap<StreamKey, StreamState>,
    receipts: BTreeMap<(StreamKey, String), StoredReceipt>,
    sequenced_receipts: BTreeMap<StreamKey, StoredSequencedReceipt>,
    rate: BTreeMap<AppKey, VecDeque<RateEntry>>,
    dropped: BTreeMap<AppKey, DropCounts>,
    stored_bytes: usize,
}

impl Default for MemoryWindowsLogBackend {
    fn default() -> Self {
        Self::new(WindowsLogLimits::default()).expect("default Windows log limits are valid")
    }
}

impl MemoryWindowsLogBackend {
    pub fn new(limits: WindowsLogLimits) -> Result<Self, PipeBrokerFault> {
        if limits.max_record_bytes == 0
            || limits.max_record_bytes > MAX_LOG_RECORD_BYTES
            || limits.max_bytes_per_minute == 0
            || limits.max_bytes_per_minute > MAX_LOG_BYTES_PER_MINUTE
            || limits.max_records_per_minute == 0
            || limits.max_records_per_minute > MAX_LOG_RECORDS_PER_MINUTE
            || limits.retention_per_stream == 0
            || limits.retention_per_stream > MAX_LOG_RETENTION_PER_STREAM
        {
            return Err(PipeBrokerFault::InvalidRequest);
        }
        Ok(Self {
            limits,
            streams: BTreeMap::new(),
            receipts: BTreeMap::new(),
            sequenced_receipts: BTreeMap::new(),
            rate: BTreeMap::new(),
            dropped: BTreeMap::new(),
            stored_bytes: 0,
        })
    }

    fn ensure_app_scope(&mut self, app: &AppKey) -> Result<(), PipeBrokerFault> {
        if self.rate.contains_key(app) {
            return Ok(());
        }
        if self.rate.len() >= MAX_LOG_APP_SCOPES {
            return Err(PipeBrokerFault::ResourceExhausted);
        }
        self.rate.insert(app.clone(), VecDeque::new());
        self.dropped.insert(app.clone(), DropCounts::default());
        Ok(())
    }

    fn mark_dropped(&mut self, app: &AppKey, bytes: usize) {
        let count = self.dropped.entry(app.clone()).or_default();
        count.records = count.records.saturating_add(1);
        count.bytes = count.bytes.saturating_add(bytes as u64);
    }

    fn prune_rate(&mut self, app: &AppKey, now: Instant) {
        if let Some(entries) = self.rate.get_mut(app) {
            while entries
                .front()
                .is_some_and(|entry| now.saturating_duration_since(entry.at) >= RATE_WINDOW)
            {
                entries.pop_front();
            }
        }
    }
}

impl WindowsLogBackend for MemoryWindowsLogBackend {
    fn append(
        &mut self,
        owner: &str,
        app_instance: &str,
        stream: &str,
        request_id: &str,
        payload: &[u8],
        session_limits: SessionLogLimits,
    ) -> Result<WindowsLogReceipt, PipeBrokerFault> {
        validate_scope(owner, app_instance, stream)?;
        validate_scope(request_id, "request", "id")?;
        session_limits
            .validate_contract()
            .map_err(|_| PipeBrokerFault::InvalidRequest)?;
        let limits = session_limits.intersect(SessionLogLimits {
            max_record_bytes: self.limits.max_record_bytes,
            max_records_per_minute: self.limits.max_records_per_minute,
            max_total_bytes_per_minute: self.limits.max_bytes_per_minute,
        });
        let app = AppKey(owner.to_owned(), app_instance.to_owned());
        let stream_key = StreamKey(owner.to_owned(), app_instance.to_owned(), stream.to_owned());
        let request_key = (stream_key.clone(), request_id.to_owned());
        self.ensure_app_scope(&app)?;
        let digest: [u8; 32] = Sha256::digest(payload).into();
        let fingerprint = append_fingerprint(&stream_key, request_id, payload);
        if let Some(stored) = self.receipts.get(&request_key) {
            if stored.fingerprint != fingerprint {
                return Err(PipeBrokerFault::Conflict);
            }
            let mut receipt = stored.receipt.clone();
            receipt.replayed = true;
            return Ok(receipt);
        }
        if payload.len() > limits.max_record_bytes {
            self.mark_dropped(&app, payload.len());
            return Err(PipeBrokerFault::ResourceExhausted);
        }
        if self.receipts.len() >= MAX_LOG_RECEIPTS {
            self.mark_dropped(&app, payload.len());
            return Err(PipeBrokerFault::ResourceExhausted);
        }
        let now = Instant::now();
        self.prune_rate(&app, now);
        let events = self.rate.get(&app).expect("scope registered above");
        let used_bytes: usize = events.iter().map(|entry| entry.bytes).sum();
        if events.len() >= limits.max_records_per_minute
            || used_bytes.saturating_add(payload.len()) > limits.max_total_bytes_per_minute
        {
            self.mark_dropped(&app, payload.len());
            return Err(PipeBrokerFault::ResourceExhausted);
        }
        if !self.streams.contains_key(&stream_key) && self.streams.len() >= MAX_LOG_STREAMS {
            self.mark_dropped(&app, payload.len());
            return Err(PipeBrokerFault::ResourceExhausted);
        }
        let evicted_bytes = self
            .streams
            .get(&stream_key)
            .map(|state| {
                let evict_count = state
                    .records
                    .len()
                    .saturating_add(1)
                    .saturating_sub(self.limits.retention_per_stream);
                state
                    .records
                    .iter()
                    .take(evict_count)
                    .map(|record| record.payload.len())
                    .sum::<usize>()
            })
            .unwrap_or(0);
        let projected_stored_bytes = self
            .stored_bytes
            .saturating_sub(evicted_bytes)
            .saturating_add(payload.len());
        if projected_stored_bytes > MAX_LOG_STORED_BYTES {
            self.mark_dropped(&app, payload.len());
            return Err(PipeBrokerFault::ResourceExhausted);
        }
        let state = self
            .streams
            .entry(stream_key)
            .or_insert_with(|| StreamState {
                next_sequence: 1,
                first_available_sequence: 1,
                records: VecDeque::new(),
            });
        let sequence = state.next_sequence;
        state.next_sequence = sequence
            .checked_add(1)
            .ok_or(PipeBrokerFault::ResourceExhausted)?;
        state.records.push_back(WindowsLogRecord {
            sequence,
            digest: hex(&digest),
            payload: payload.to_vec(),
        });
        while state.records.len() > self.limits.retention_per_stream {
            state.records.pop_front();
        }
        state.first_available_sequence = state
            .records
            .front()
            .map(|entry| entry.sequence)
            .unwrap_or(state.next_sequence);
        self.rate
            .get_mut(&app)
            .expect("scope registered above")
            .push_back(RateEntry {
                at: now,
                bytes: payload.len(),
            });
        self.stored_bytes = projected_stored_bytes;
        let receipt = WindowsLogReceipt {
            sequence,
            digest: hex(&digest),
            replayed: false,
        };
        self.receipts.insert(
            request_key,
            StoredReceipt {
                fingerprint,
                receipt: receipt.clone(),
            },
        );
        Ok(receipt)
    }

    fn append_sequenced(
        &mut self,
        owner: &str,
        app_instance: &str,
        stream: &str,
        request_id: &str,
        expected_previous_sequence: u64,
        payload: &[u8],
        session_limits: SessionLogLimits,
    ) -> Result<WindowsLogReceipt, PipeBrokerFault> {
        validate_scope(owner, app_instance, stream)?;
        validate_scope(request_id, "request", "id")?;
        session_limits
            .validate_contract()
            .map_err(|_| PipeBrokerFault::InvalidRequest)?;
        let limits = session_limits.intersect(SessionLogLimits {
            max_record_bytes: self.limits.max_record_bytes,
            max_records_per_minute: self.limits.max_records_per_minute,
            max_total_bytes_per_minute: self.limits.max_bytes_per_minute,
        });
        let app = AppKey(owner.to_owned(), app_instance.to_owned());
        let stream_key = StreamKey(owner.to_owned(), app_instance.to_owned(), stream.to_owned());
        let current_sequence = self
            .streams
            .get(&stream_key)
            .map(|state| state.next_sequence.saturating_sub(1))
            .unwrap_or(0);
        let fingerprint = sequenced_append_fingerprint(
            &stream_key,
            request_id,
            expected_previous_sequence,
            payload,
        );
        if expected_previous_sequence < current_sequence {
            let is_latest_retry =
                expected_previous_sequence.checked_add(1) == Some(current_sequence);
            let Some(stored) = self.sequenced_receipts.get(&stream_key) else {
                return Err(PipeBrokerFault::Conflict);
            };
            if is_latest_retry
                && stored.expected_previous_sequence == expected_previous_sequence
                && stored.request_id == request_id
                && stored.fingerprint == fingerprint
            {
                let mut receipt = stored.receipt.clone();
                receipt.replayed = true;
                return Ok(receipt);
            }
            return Err(PipeBrokerFault::Conflict);
        }
        if expected_previous_sequence > current_sequence
            || self
                .sequenced_receipts
                .get(&stream_key)
                .is_some_and(|stored| stored.request_id == request_id)
        {
            return Err(PipeBrokerFault::Conflict);
        }

        self.ensure_app_scope(&app)?;
        if payload.len() > limits.max_record_bytes {
            self.mark_dropped(&app, payload.len());
            return Err(PipeBrokerFault::ResourceExhausted);
        }
        let now = Instant::now();
        self.prune_rate(&app, now);
        let events = self.rate.get(&app).expect("scope registered above");
        let used_bytes: usize = events.iter().map(|entry| entry.bytes).sum();
        if events.len() >= limits.max_records_per_minute
            || used_bytes.saturating_add(payload.len()) > limits.max_total_bytes_per_minute
        {
            self.mark_dropped(&app, payload.len());
            return Err(PipeBrokerFault::ResourceExhausted);
        }
        if !self.streams.contains_key(&stream_key) && self.streams.len() >= MAX_LOG_STREAMS {
            self.mark_dropped(&app, payload.len());
            return Err(PipeBrokerFault::ResourceExhausted);
        }
        let digest: [u8; 32] = Sha256::digest(payload).into();
        let evicted_bytes = self
            .streams
            .get(&stream_key)
            .map(|state| {
                let evict_count = state
                    .records
                    .len()
                    .saturating_add(1)
                    .saturating_sub(self.limits.retention_per_stream);
                state
                    .records
                    .iter()
                    .take(evict_count)
                    .map(|record| record.payload.len())
                    .sum::<usize>()
            })
            .unwrap_or(0);
        let projected_stored_bytes = self
            .stored_bytes
            .saturating_sub(evicted_bytes)
            .saturating_add(payload.len());
        if projected_stored_bytes > MAX_LOG_STORED_BYTES {
            self.mark_dropped(&app, payload.len());
            return Err(PipeBrokerFault::ResourceExhausted);
        }
        let state = self
            .streams
            .entry(stream_key.clone())
            .or_insert_with(|| StreamState {
                next_sequence: 1,
                first_available_sequence: 1,
                records: VecDeque::new(),
            });
        let sequence = state.next_sequence;
        state.next_sequence = sequence
            .checked_add(1)
            .ok_or(PipeBrokerFault::ResourceExhausted)?;
        state.records.push_back(WindowsLogRecord {
            sequence,
            digest: hex(&digest),
            payload: payload.to_vec(),
        });
        while state.records.len() > self.limits.retention_per_stream {
            state.records.pop_front();
        }
        state.first_available_sequence = state
            .records
            .front()
            .map(|entry| entry.sequence)
            .unwrap_or(state.next_sequence);
        self.rate
            .get_mut(&app)
            .expect("scope registered above")
            .push_back(RateEntry {
                at: now,
                bytes: payload.len(),
            });
        self.stored_bytes = projected_stored_bytes;
        let receipt = WindowsLogReceipt {
            sequence,
            digest: hex(&digest),
            replayed: false,
        };
        self.sequenced_receipts.insert(
            stream_key,
            StoredSequencedReceipt {
                request_id: request_id.to_owned(),
                expected_previous_sequence,
                fingerprint,
                receipt: receipt.clone(),
            },
        );
        Ok(receipt)
    }

    fn append_head(
        &mut self,
        owner: &str,
        app_instance: &str,
        stream: &str,
    ) -> Result<u64, PipeBrokerFault> {
        validate_scope(owner, app_instance, stream)?;
        let key = StreamKey(owner.to_owned(), app_instance.to_owned(), stream.to_owned());
        Ok(self
            .streams
            .get(&key)
            .map(|state| state.next_sequence.saturating_sub(1))
            .unwrap_or(0))
    }

    fn tail(
        &mut self,
        owner: &str,
        app_instance: &str,
        stream: &str,
        after_sequence: u64,
        limit: usize,
    ) -> Result<WindowsLogPage, PipeBrokerFault> {
        validate_scope(owner, app_instance, stream)?;
        if limit == 0 || limit > MAX_LOG_PAGE {
            return Err(PipeBrokerFault::InvalidRequest);
        }
        let app = AppKey(owner.to_owned(), app_instance.to_owned());
        let key = StreamKey(owner.to_owned(), app_instance.to_owned(), stream.to_owned());
        let dropped = self.dropped.get(&app).copied().unwrap_or_default();
        let Some(state) = self.streams.get(&key) else {
            if after_sequence != 0 {
                return Err(PipeBrokerFault::InvalidRequest);
            }
            return Ok(WindowsLogPage {
                first_available_sequence: 1,
                latest_sequence: 0,
                next_sequence: 0,
                has_gap: false,
                has_more: false,
                dropped_records: dropped.records,
                dropped_bytes: dropped.bytes,
                entries: Vec::new(),
            });
        };
        let latest_sequence = state.next_sequence - 1;
        if after_sequence > latest_sequence {
            return Err(PipeBrokerFault::InvalidRequest);
        }
        let has_gap = after_sequence.saturating_add(1) < state.first_available_sequence;
        let cursor = if has_gap {
            state.first_available_sequence - 1
        } else {
            after_sequence
        };
        let mut entries: Vec<_> = state
            .records
            .iter()
            .filter(|entry| entry.sequence > cursor)
            .take(limit + 1)
            .cloned()
            .collect();
        let has_more = entries.len() > limit;
        if has_more {
            entries.truncate(limit);
        }
        let next_sequence = entries
            .last()
            .map(|entry| entry.sequence)
            .unwrap_or(after_sequence);
        Ok(WindowsLogPage {
            first_available_sequence: state.first_available_sequence,
            latest_sequence,
            next_sequence,
            has_gap,
            has_more,
            dropped_records: dropped.records,
            dropped_bytes: dropped.bytes,
            entries,
        })
    }

    fn export(
        &mut self,
        owner: &str,
        app_instance: &str,
        stream: &str,
        after_sequence: u64,
        limit: usize,
    ) -> Result<WindowsLogExport, PipeBrokerFault> {
        let page = self.tail(owner, app_instance, stream, after_sequence, limit)?;
        let mut ndjson = Vec::new();
        for record in &page.entries {
            serde_json::to_writer(&mut ndjson, record).map_err(|_| PipeBrokerFault::Unavailable)?;
            ndjson.push(b'\n');
        }
        let digest = Sha256::digest(&ndjson);
        Ok(WindowsLogExport {
            stream: stream.to_owned(),
            first_available_sequence: page.first_available_sequence,
            latest_sequence: page.latest_sequence,
            next_sequence: page.next_sequence,
            has_gap: page.has_gap,
            has_more: page.has_more,
            dropped_records: page.dropped_records,
            dropped_bytes: page.dropped_bytes,
            records: page.entries.len(),
            sha256: hex(&digest),
            ndjson,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppendRequest {
    stream: String,
    payload: Vec<u8>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AppendSequencedRequest {
    stream: String,
    expected_previous_sequence: u64,
    payload: Vec<u8>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HeadRequest {
    stream: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadRequest {
    stream: String,
    after_sequence: u64,
    limit: usize,
}

/// Authenticated operation handler. Owner and app instance come from the
/// session; the request can choose only a stream name within that app scope.
pub fn dispatch_windows_log<B: WindowsLogBackend + ?Sized>(
    session: &AuthorizedWindowsSession,
    context: &AuthorizedRequestContext<AppSessionContext>,
    request: &BrokerRequest,
    backend: &mut B,
) -> Result<Value, PipeBrokerFault> {
    authorize_windows_log_request(context, request)?;
    let owner = &session.context.owner;
    let app_instance = &session.context.app_instance;
    match request.operation {
        Operation::OzmaLogAppend => {
            let body: AppendRequest = serde_json::from_value(request.payload.0.clone())
                .map_err(|_| PipeBrokerFault::InvalidRequest)?;
            let stream = scoped_stream(app_instance, &body.stream)?;
            let receipt = backend.append(
                owner,
                app_instance,
                &stream,
                &request.request_id,
                &body.payload,
                context
                    .session()
                    .session_log_limits
                    .ok_or(PipeBrokerFault::Denied)?,
            )?;
            serde_json::to_value(receipt).map_err(|_| PipeBrokerFault::Unavailable)
        }
        Operation::OzmaLogAppendSequenced => {
            let body: AppendSequencedRequest = serde_json::from_value(request.payload.0.clone())
                .map_err(|_| PipeBrokerFault::InvalidRequest)?;
            let stream = scoped_stream(app_instance, &body.stream)?;
            let receipt = backend.append_sequenced(
                owner,
                app_instance,
                &stream,
                &request.request_id,
                body.expected_previous_sequence,
                &body.payload,
                context
                    .session()
                    .session_log_limits
                    .ok_or(PipeBrokerFault::Denied)?,
            )?;
            serde_json::to_value(receipt).map_err(|_| PipeBrokerFault::Unavailable)
        }
        Operation::OzmaLogHead => {
            let body: HeadRequest = serde_json::from_value(request.payload.0.clone())
                .map_err(|_| PipeBrokerFault::InvalidRequest)?;
            let stream = scoped_stream(app_instance, &body.stream)?;
            let latest_sequence = backend.append_head(owner, app_instance, &stream)?;
            Ok(serde_json::json!({"latest_sequence":latest_sequence}))
        }
        Operation::OzmaLogTail | Operation::OzmaLogExport => {
            let body: ReadRequest = serde_json::from_value(request.payload.0.clone())
                .map_err(|_| PipeBrokerFault::InvalidRequest)?;
            if body.limit == 0 || body.limit > MAX_LOG_PAGE {
                return Err(PipeBrokerFault::InvalidRequest);
            }
            let stream = scoped_stream(app_instance, &body.stream)?;
            let mut limit = body.limit;
            loop {
                let value = if request.operation == Operation::OzmaLogTail {
                    serde_json::to_value(backend.tail(
                        owner,
                        app_instance,
                        &stream,
                        body.after_sequence,
                        limit,
                    )?)
                    .map_err(|_| PipeBrokerFault::Unavailable)?
                } else {
                    let mut export =
                        backend.export(owner, app_instance, &stream, body.after_sequence, limit)?;
                    export.stream = body.stream.clone();
                    serde_json::to_value(export).map_err(|_| PipeBrokerFault::Unavailable)?
                };
                if serde_json::to_vec(&value)
                    .map(|encoded| encoded.len() <= MAX_LOG_RESPONSE_BYTES)
                    .unwrap_or(false)
                {
                    return Ok(value);
                }
                if limit == 1 {
                    return Err(PipeBrokerFault::ResourceExhausted);
                }
                limit -= 1;
            }
        }
        _ => Err(PipeBrokerFault::Unsupported),
    }
}

pub(super) fn authorize_windows_log_request(
    context: &AuthorizedRequestContext<AppSessionContext>,
    request: &BrokerRequest,
) -> Result<(), PipeBrokerFault> {
    context.authorize_request(request)?;
    let required_capability = match request.operation {
        Operation::OzmaLogAppend | Operation::OzmaLogAppendSequenced | Operation::OzmaLogHead => {
            LOG_APPEND_CAPABILITY
        }
        Operation::OzmaLogTail | Operation::OzmaLogExport => LOG_READ_CAPABILITY,
        _ => return Err(PipeBrokerFault::Unsupported),
    };
    if context
        .capability_grants()
        .iter()
        .any(|grant| grant == required_capability)
    {
        if context
            .session()
            .session_log_limits
            .is_none_or(|limits| limits.validate_contract().is_err())
        {
            return Err(PipeBrokerFault::Denied);
        }
        Ok(())
    } else {
        Err(PipeBrokerFault::Denied)
    }
}

fn scoped_stream(app_instance: &str, stream: &str) -> Result<String, PipeBrokerFault> {
    if app_instance.is_empty()
        || app_instance.len() > MAX_LOG_STREAM_BYTES
        || stream.is_empty()
        || stream.len() > 48
        || !stream
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-:@".contains(&byte))
    {
        return Err(PipeBrokerFault::InvalidRequest);
    }
    let mut digest = Sha256::new();
    digest.update(b"ozma-log-app-stream-v1\0");
    digest.update(app_instance.as_bytes());
    digest.update([0]);
    digest.update(stream.as_bytes());
    Ok(format!("app-{}", hex(&digest.finalize())))
}

fn validate_scope(owner: &str, app_instance: &str, stream: &str) -> Result<(), PipeBrokerFault> {
    for value in [owner, app_instance, stream] {
        if value.is_empty()
            || value.len() > MAX_LOG_STREAM_BYTES
            || value
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte == 0)
        {
            return Err(PipeBrokerFault::InvalidRequest);
        }
    }
    Ok(())
}

fn append_fingerprint(stream: &StreamKey, request_id: &str, payload: &[u8]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"ozmaos-windows-log-append-v1\0");
    for part in [
        stream.0.as_str(),
        stream.1.as_str(),
        stream.2.as_str(),
        request_id,
    ] {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part.as_bytes());
    }
    digest.update((payload.len() as u64).to_be_bytes());
    digest.update(payload);
    digest.finalize().into()
}

fn sequenced_append_fingerprint(
    stream: &StreamKey,
    request_id: &str,
    expected_previous_sequence: u64,
    payload: &[u8],
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"ozmaos-windows-log-append-sequenced-v1\0");
    for part in [
        stream.0.as_str(),
        stream.1.as_str(),
        stream.2.as_str(),
        request_id,
    ] {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part.as_bytes());
    }
    digest.update(expected_previous_sequence.to_be_bytes());
    digest.update((payload.len() as u64).to_be_bytes());
    digest.update(payload);
    digest.finalize().into()
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0xf) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AuthorizedWindowsSession, CanonicalRuntimeBridge, CoreServicesRuntimeBridge,
        HealthSnapshot, PipeRequestFrame, PrivateSetting, PrivateSettingsBackend,
        PrivateSettingsBackendError, PrivateSettingsReceipt, PrivateSettingsScope,
    };
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    const APPEND_GRANT: u32 = 20;
    const SEQUENCED_APPEND_GRANT: u32 = 44;
    const HEAD_GRANT: u32 = 45;
    const TAIL_GRANT: u32 = 21;
    const EXPORT_GRANT: u32 = 22;

    const fn app_log_limits(
        max_record_bytes: usize,
        max_records_per_minute: usize,
        max_total_bytes_per_minute: usize,
    ) -> SessionLogLimits {
        SessionLogLimits {
            max_record_bytes,
            max_records_per_minute,
            max_total_bytes_per_minute,
        }
    }

    const fn default_app_log_limits() -> SessionLogLimits {
        app_log_limits(MAX_LOG_RECORD_BYTES, 100, 1024 * 1024)
    }

    fn session(operations: &[u32], capabilities: &[&str]) -> AuthorizedWindowsSession {
        AuthorizedWindowsSession::new(
            AppSessionContext {
                app_instance: "app-a".into(),
                session: "session-a".into(),
                owner: "owner-a".into(),
                artifact_sha256: Some("a".repeat(64)),
                session_log_limits: capabilities
                    .iter()
                    .any(|capability| {
                        matches!(*capability, LOG_APPEND_CAPABILITY | LOG_READ_CAPABILITY)
                    })
                    .then_some(default_app_log_limits()),
                settings: None,
            },
            capabilities
                .iter()
                .map(|capability| capability.to_string())
                .collect(),
            operations.iter().copied().collect(),
        )
        .unwrap()
    }

    fn request(
        session: &AuthorizedWindowsSession,
        operation: u32,
        request_id: &str,
        payload: Value,
    ) -> (AuthorizedRequestContext<AppSessionContext>, BrokerRequest) {
        let frame = PipeRequestFrame {
            request_id: request_id.into(),
            operation,
            payload,
        };
        let request = frame.canonical_request(session).unwrap();
        let context = AuthorizedRequestContext::authorize(
            session.context.clone(),
            &request,
            session
                .allowed_operations
                .iter()
                .filter_map(|code| super::super::operation_from_pipe_code(*code)),
            session.granted_capabilities.iter().cloned(),
        )
        .unwrap();
        (context, request)
    }

    fn id(value: u8) -> String {
        format!("{:064x}", value)
    }

    #[test]
    fn authenticated_append_tail_export_replay_and_app_scoping() {
        let session = session(
            &[APPEND_GRANT, TAIL_GRANT, EXPORT_GRANT],
            &[LOG_APPEND_CAPABILITY, LOG_READ_CAPABILITY],
        );
        let mut provider = MemoryWindowsLogBackend::default();
        let (context, append) = request(
            &session,
            APPEND_GRANT,
            &id(1),
            json!({"stream":"stdout","payload":[104,105]}),
        );
        let receipt = dispatch_windows_log(&session, &context, &append, &mut provider).unwrap();
        assert_eq!(receipt["sequence"], 1);
        assert_eq!(receipt["replayed"], false);
        let replay = dispatch_windows_log(&session, &context, &append, &mut provider).unwrap();
        assert_eq!(replay["replayed"], true);
        let (context, changed) = request(
            &session,
            APPEND_GRANT,
            &id(1),
            json!({"stream":"stdout","payload":[110,111]}),
        );
        assert_eq!(
            dispatch_windows_log(&session, &context, &changed, &mut provider),
            Err(PipeBrokerFault::Conflict)
        );

        let (context, tail) = request(
            &session,
            TAIL_GRANT,
            &id(2),
            json!({"stream":"stdout","after_sequence":0,"limit":4}),
        );
        let page = dispatch_windows_log(&session, &context, &tail, &mut provider).unwrap();
        assert_eq!(page["entries"][0]["payload"], json!([104, 105]));
        assert_eq!(page["dropped_records"], 0);

        let (context, export) = request(
            &session,
            EXPORT_GRANT,
            &id(3),
            json!({"stream":"stdout","after_sequence":0,"limit":4}),
        );
        let export = dispatch_windows_log(&session, &context, &export, &mut provider).unwrap();
        let ndjson = export["ndjson"].as_str().unwrap().as_bytes().to_vec();
        assert_eq!(export["records"], 1);
        assert_eq!(export["stream"], "stdout");
        let exported_record: Value = serde_json::from_slice(&ndjson[..ndjson.len() - 1]).unwrap();
        assert_eq!(exported_record["payload"], json!([104, 105]));
        assert_eq!(export["sha256"], hex(&Sha256::digest(&ndjson)));

        let other = session_for_owner("owner-b", "app-b");
        let (context, tail) = request(
            &other,
            TAIL_GRANT,
            &id(4),
            json!({"stream":"stdout","after_sequence":0,"limit":4}),
        );
        let page = dispatch_windows_log(&other, &context, &tail, &mut provider).unwrap();
        assert_eq!(page["entries"], json!([]));
    }

    fn session_for_owner(owner: &str, app: &str) -> AuthorizedWindowsSession {
        AuthorizedWindowsSession::new(
            AppSessionContext {
                app_instance: app.into(),
                session: "session-a".into(),
                owner: owner.into(),
                artifact_sha256: Some("b".repeat(64)),
                session_log_limits: Some(default_app_log_limits()),
                settings: None,
            },
            [LOG_READ_CAPABILITY.to_owned()].into_iter().collect(),
            [TAIL_GRANT].into_iter().collect(),
        )
        .unwrap()
    }

    fn log_session(app_instance: &str, limits: SessionLogLimits) -> AuthorizedWindowsSession {
        let mut session = session(
            &[APPEND_GRANT, TAIL_GRANT],
            &[LOG_APPEND_CAPABILITY, LOG_READ_CAPABILITY],
        );
        session.context.app_instance = app_instance.to_owned();
        session.context.session_log_limits = Some(limits);
        session
    }

    #[test]
    fn quotas_report_dropped_records_and_replay_does_not_consume_rate() {
        let session = session(
            &[APPEND_GRANT, TAIL_GRANT],
            &[LOG_APPEND_CAPABILITY, LOG_READ_CAPABILITY],
        );
        let mut provider = MemoryWindowsLogBackend::new(WindowsLogLimits {
            max_record_bytes: 4,
            max_bytes_per_minute: 4,
            max_records_per_minute: 2,
            retention_per_stream: 4,
        })
        .unwrap();
        for (number, bytes) in [(1, vec![1, 2]), (2, vec![3, 4])] {
            let (context, append) = request(
                &session,
                APPEND_GRANT,
                &id(number),
                json!({"stream":"stderr","payload":bytes}),
            );
            dispatch_windows_log(&session, &context, &append, &mut provider).unwrap();
        }
        let (context, append) = request(
            &session,
            APPEND_GRANT,
            &id(3),
            json!({"stream":"stderr","payload":[5]}),
        );
        assert_eq!(
            dispatch_windows_log(&session, &context, &append, &mut provider),
            Err(PipeBrokerFault::ResourceExhausted)
        );
        let (context, tail) = request(
            &session,
            TAIL_GRANT,
            &id(4),
            json!({"stream":"stderr","after_sequence":0,"limit":4}),
        );
        let page = dispatch_windows_log(&session, &context, &tail, &mut provider).unwrap();
        assert_eq!(page["dropped_records"], 1);
        assert_eq!(page["dropped_bytes"], 1);
        assert_eq!(page["entries"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn app_log_limits_apply_independently_under_host_backend_caps() {
        let mut provider = MemoryWindowsLogBackend::new(WindowsLogLimits {
            max_record_bytes: 4,
            max_bytes_per_minute: 8,
            max_records_per_minute: 4,
            retention_per_stream: 8,
        })
        .unwrap();
        let narrow = log_session("app-narrow", app_log_limits(2, 8, 3));
        let wide = log_session("app-wide", default_app_log_limits());

        for (session, request_id, payload) in [
            (&narrow, id(60), vec![1, 2, 3]),
            (&narrow, id(61), vec![1, 2]),
            (&narrow, id(62), vec![3]),
            (&narrow, id(63), vec![4]),
            (&wide, id(64), vec![1, 2, 3, 4, 5]),
            (&wide, id(65), vec![1, 2, 3, 4]),
            (&wide, id(66), vec![5, 6, 7, 8]),
            (&wide, id(67), vec![9]),
        ] {
            let (context, append) = request(
                session,
                APPEND_GRANT,
                &request_id,
                json!({"stream":"stdout","payload":payload}),
            );
            let result = dispatch_windows_log(session, &context, &append, &mut provider);
            match request_id.as_str() {
                value
                    if value == id(61) || value == id(62) || value == id(65) || value == id(66) =>
                {
                    assert!(result.is_ok(), "expected append {value} to fit its limits");
                }
                _ => assert_eq!(result, Err(PipeBrokerFault::ResourceExhausted)),
            }
        }
        assert_eq!(
            provider.rate[&AppKey("owner-a".into(), "app-narrow".into())].len(),
            2
        );
        assert_eq!(
            provider.rate[&AppKey("owner-a".into(), "app-wide".into())].len(),
            2
        );
    }

    #[test]
    fn retention_reports_a_gap_when_the_cursor_predates_kept_records() {
        let mut provider = MemoryWindowsLogBackend::new(WindowsLogLimits {
            max_record_bytes: 4,
            max_bytes_per_minute: 16,
            max_records_per_minute: 4,
            retention_per_stream: 1,
        })
        .unwrap();
        provider
            .append(
                "owner-a",
                "app-a",
                "stream-a",
                &id(20),
                &[1],
                default_app_log_limits(),
            )
            .unwrap();
        provider
            .append(
                "owner-a",
                "app-a",
                "stream-a",
                &id(21),
                &[2],
                default_app_log_limits(),
            )
            .unwrap();
        let page = provider.tail("owner-a", "app-a", "stream-a", 0, 4).unwrap();
        assert!(page.has_gap);
        assert_eq!(page.first_available_sequence, 2);
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].sequence, 2);
    }

    #[test]
    fn sequenced_appends_replay_latest_reject_stale_and_accept_identical_events() {
        let mut provider = MemoryWindowsLogBackend::default();
        assert_eq!(provider.append_head("owner-a", "app-a", "stream-a"), Ok(0));
        let first = provider
            .append_sequenced(
                "owner-a",
                "app-a",
                "stream-a",
                "request-0",
                0,
                b"same payload",
                default_app_log_limits(),
            )
            .unwrap();
        assert_eq!(first.sequence, 1);
        let replay = provider
            .append_sequenced(
                "owner-a",
                "app-a",
                "stream-a",
                "request-0",
                0,
                b"same payload",
                default_app_log_limits(),
            )
            .unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.sequence, 1);

        let second = provider
            .append_sequenced(
                "owner-a",
                "app-a",
                "stream-a",
                "request-1",
                1,
                b"same payload",
                default_app_log_limits(),
            )
            .unwrap();
        assert_eq!(second.sequence, 2);
        assert!(!second.replayed);
        assert_eq!(provider.append_head("owner-a", "app-a", "stream-a"), Ok(2));
        for (request_id, expected, payload) in [
            ("request-0", 0, b"same payload".as_slice()),
            ("request-1", 1, b"changed payload".as_slice()),
            ("future", 4, b"same payload".as_slice()),
        ] {
            assert_eq!(
                provider.append_sequenced(
                    "owner-a",
                    "app-a",
                    "stream-a",
                    request_id,
                    expected,
                    payload,
                    default_app_log_limits(),
                ),
                Err(PipeBrokerFault::Conflict)
            );
        }
    }

    #[test]
    fn windows_memory_sequenced_log_matches_shared_vector_and_volatile_reopen() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/sequenced-log-provider-v1.json"
        ))
        .unwrap();
        assert_eq!(vector["vector_version"], 1);
        let scope = &vector["scope"];
        let owner = scope["owner"].as_str().unwrap();
        let app_instance = scope["app_instance"].as_str().unwrap();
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
        let limits = default_app_log_limits();
        let mut provider = MemoryWindowsLogBackend::default();
        assert_eq!(
            provider.append_head(owner, app_instance, stream),
            Ok(vector["initial_head"].as_u64().unwrap())
        );

        let append = |provider: &mut MemoryWindowsLogBackend, request: &serde_json::Value| {
            provider.append_sequenced(
                owner,
                app_instance,
                stream,
                request["request_id"].as_str().unwrap(),
                request["expected_previous_sequence"].as_u64().unwrap(),
                &payload(&request["payload_hex"]),
                limits,
            )
        };
        for key in ["first_append", "first_exact_replay", "second_append"] {
            let expected = &vector[key];
            let receipt = append(&mut provider, expected).unwrap();
            assert_eq!(receipt.sequence, expected["sequence"]);
            assert_eq!(receipt.replayed, expected["replayed"]);
        }
        for denial in vector["denials"].as_array().unwrap() {
            assert_eq!(denial["result"], "conflict");
            assert_eq!(
                append(&mut provider, denial),
                Err(PipeBrokerFault::Conflict)
            );
        }
        let after_denials = &vector["after_denials"];
        let page = provider.tail(owner, app_instance, stream, 0, 8).unwrap();
        assert_eq!(page.latest_sequence, after_denials["head"]);
        let expected_payloads = after_denials["payloads_hex"]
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

        // This backend is deliberately volatile. The same shared vector
        // defines its reopen observable separately from durable providers.
        drop(provider);
        let mut reopened = MemoryWindowsLogBackend::default();
        let volatile = &vector["volatile_reopen"];
        assert_eq!(
            reopened.append_head(owner, app_instance, stream),
            Ok(volatile["head"].as_u64().unwrap())
        );
        let reopened_page = reopened.tail(owner, app_instance, stream, 0, 8).unwrap();
        assert!(volatile["payloads_hex"].as_array().unwrap().is_empty());
        assert!(reopened_page.entries.is_empty());
    }

    #[test]
    fn sequenced_appends_keep_one_receipt_per_stream_beyond_legacy_cap() {
        let mut provider = MemoryWindowsLogBackend::default();
        for expected in 0..(MAX_LOG_RECEIPTS as u64 + 2) {
            if let Some(events) = provider
                .rate
                .get_mut(&AppKey("owner-a".into(), "app-a".into()))
            {
                events.clear();
            }
            let receipt = provider
                .append_sequenced(
                    "owner-a",
                    "app-a",
                    "stream-a",
                    &format!("request-{expected}"),
                    expected,
                    b"repeat",
                    default_app_log_limits(),
                )
                .unwrap();
            assert_eq!(receipt.sequence, expected + 1);
        }
        let key = StreamKey("owner-a".into(), "app-a".into(), "stream-a".into());
        assert!(provider.receipts.is_empty());
        assert_eq!(provider.sequenced_receipts.len(), 1);
        assert_eq!(
            provider.append_head("owner-a", "app-a", "stream-a"),
            Ok(4098)
        );
        assert_eq!(
            provider.streams[&key].records.len(),
            MAX_LOG_RETENTION_PER_STREAM
        );
    }

    #[test]
    fn maximum_record_fits_tail_and_export_inside_full_pipe_envelope() {
        let session = session(
            &[APPEND_GRANT, TAIL_GRANT, EXPORT_GRANT],
            &[LOG_APPEND_CAPABILITY, LOG_READ_CAPABILITY],
        );
        let mut provider = MemoryWindowsLogBackend::default();
        let payload = vec![u8::MAX; MAX_LOG_RECORD_BYTES];
        let (context, append) = request(
            &session,
            APPEND_GRANT,
            &id(30),
            json!({"stream":"max","payload":payload}),
        );
        dispatch_windows_log(&session, &context, &append, &mut provider).unwrap();

        for (operation, request_id) in [(TAIL_GRANT, id(31)), (EXPORT_GRANT, id(32))] {
            let (context, read) = request(
                &session,
                operation,
                &request_id,
                json!({"stream":"max","after_sequence":0,"limit":MAX_LOG_PAGE}),
            );
            let result = dispatch_windows_log(&session, &context, &read, &mut provider).unwrap();
            let frame = super::super::encode_response_frame(&request_id, Ok(result)).unwrap();
            let response_len = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
            assert!(response_len <= super::super::MAX_BROKER_FRAME_BYTES);
            assert!(frame.len() <= super::super::MAX_BROKER_FRAME_BYTES + 4);
        }
    }

    #[test]
    fn app_scope_and_global_storage_caps_reject_without_growing_state() {
        let mut backend = MemoryWindowsLogBackend::default();
        for index in 0..MAX_LOG_APP_SCOPES {
            let owner = format!("owner-{index}");
            backend
                .append(
                    &owner,
                    "app",
                    "stream",
                    &format!("{index:064x}"),
                    &[index as u8],
                    default_app_log_limits(),
                )
                .unwrap();
        }
        assert_eq!(backend.rate.len(), MAX_LOG_APP_SCOPES);
        assert_eq!(backend.dropped.len(), MAX_LOG_APP_SCOPES);
        assert_eq!(backend.streams.len(), MAX_LOG_STREAMS);
        assert_eq!(backend.receipts.len(), MAX_LOG_APP_SCOPES);
        assert_eq!(
            backend.append(
                "owner-over-cap",
                "app",
                "stream",
                &id(40),
                &[1],
                default_app_log_limits(),
            ),
            Err(PipeBrokerFault::ResourceExhausted)
        );
        assert_eq!(backend.rate.len(), MAX_LOG_APP_SCOPES);
        assert_eq!(backend.dropped.len(), MAX_LOG_APP_SCOPES);
        assert_eq!(backend.streams.len(), MAX_LOG_STREAMS);
        assert_eq!(backend.receipts.len(), MAX_LOG_APP_SCOPES);

        assert!(matches!(
            MemoryWindowsLogBackend::new(WindowsLogLimits {
                retention_per_stream: MAX_LOG_RETENTION_PER_STREAM + 1,
                ..WindowsLogLimits::default()
            }),
            Err(PipeBrokerFault::InvalidRequest)
        ));

        let mut bytes_capped = MemoryWindowsLogBackend::default();
        let app = AppKey("owner".into(), "app".into());
        bytes_capped.ensure_app_scope(&app).unwrap();
        bytes_capped.stored_bytes = MAX_LOG_STORED_BYTES;
        assert_eq!(
            bytes_capped.append(
                "owner",
                "app",
                "stream",
                &id(41),
                &[1],
                default_app_log_limits(),
            ),
            Err(PipeBrokerFault::ResourceExhausted)
        );
        assert_eq!(bytes_capped.stored_bytes, MAX_LOG_STORED_BYTES);
        assert!(bytes_capped.streams.is_empty());
        assert!(bytes_capped.receipts.is_empty());
    }

    #[test]
    fn ndjson_text_representation_and_deserialization_preserve_exact_bytes() {
        let bytes = br#"{"sequence":1,"digest":"00","payload":[255]}"#
            .iter()
            .copied()
            .chain([b'\n'])
            .collect::<Vec<_>>();
        let encoded = serde_json::to_value(WindowsLogExport {
            stream: "s".into(),
            first_available_sequence: 1,
            latest_sequence: 1,
            next_sequence: 1,
            has_gap: false,
            has_more: false,
            dropped_records: 0,
            dropped_bytes: 0,
            records: 1,
            sha256: hex(&Sha256::digest(&bytes)),
            ndjson: bytes.clone(),
        })
        .unwrap();
        assert!(encoded["ndjson"].is_string());
        let decoded: WindowsLogExport = serde_json::from_value(encoded.clone()).unwrap();
        assert_eq!(decoded.ndjson, bytes);
        assert_eq!(decoded.sha256, hex(&Sha256::digest(&decoded.ndjson)));
    }

    struct CountingBackend(Arc<AtomicUsize>);
    impl WindowsLogBackend for CountingBackend {
        fn append(
            &mut self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: &[u8],
            _: SessionLogLimits,
        ) -> Result<WindowsLogReceipt, PipeBrokerFault> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(PipeBrokerFault::Unavailable)
        }
        fn tail(
            &mut self,
            _: &str,
            _: &str,
            _: &str,
            _: u64,
            _: usize,
        ) -> Result<WindowsLogPage, PipeBrokerFault> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(PipeBrokerFault::Unavailable)
        }
        fn export(
            &mut self,
            _: &str,
            _: &str,
            _: &str,
            _: u64,
            _: usize,
        ) -> Result<WindowsLogExport, PipeBrokerFault> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(PipeBrokerFault::Unavailable)
        }
    }

    #[test]
    fn missing_grants_are_denied_before_provider_and_absent_provider_is_unavailable() {
        let denied_session = session(&[APPEND_GRANT], &[]);
        let frame = PipeRequestFrame {
            request_id: id(5),
            operation: APPEND_GRANT,
            payload: json!({"stream":"s","payload":[1]}),
        };
        assert_eq!(
            frame.canonical_request(&denied_session),
            Err(PipeBrokerFault::Denied)
        );

        let allowed = session(&[APPEND_GRANT], &[LOG_APPEND_CAPABILITY]);
        let (context, append) = request(
            &allowed,
            APPEND_GRANT,
            &id(6),
            json!({"stream":"s","payload":[1]}),
        );
        let mut absent = UnavailableWindowsLogBackend;
        assert_eq!(
            dispatch_windows_log(&allowed, &context, &append, &mut absent),
            Err(PipeBrokerFault::Unavailable)
        );

        let calls = Arc::new(AtomicUsize::new(0));
        let mut counting = CountingBackend(calls.clone());
        assert_eq!(
            dispatch_windows_log(&allowed, &context, &append, &mut counting),
            Err(PipeBrokerFault::Unavailable)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let mut missing_limits = session(&[APPEND_GRANT], &[LOG_APPEND_CAPABILITY]);
        missing_limits.context.session_log_limits = None;
        let (context, append) = request(
            &missing_limits,
            APPEND_GRANT,
            &id(7),
            json!({"stream":"s","payload":[1]}),
        );
        assert_eq!(
            dispatch_windows_log(&missing_limits, &context, &append, &mut counting),
            Err(PipeBrokerFault::Denied)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    struct UnusedSettings;

    impl PrivateSettingsBackend for UnusedSettings {
        fn get(
            &mut self,
            _scope: &PrivateSettingsScope,
            _key: &str,
        ) -> Result<PrivateSetting, PrivateSettingsBackendError> {
            Err(PrivateSettingsBackendError::BackendUnavailable)
        }

        fn put(
            &mut self,
            _scope: &PrivateSettingsScope,
            _request_id: &str,
            _key: &str,
            _value: &Value,
            _expected_revision: u64,
        ) -> Result<PrivateSettingsReceipt, PrivateSettingsBackendError> {
            Err(PrivateSettingsBackendError::BackendUnavailable)
        }

        fn lookup_receipt(
            &mut self,
            _scope: &PrivateSettingsScope,
            _request_id: &str,
        ) -> Result<Option<PrivateSettingsReceipt>, PrivateSettingsBackendError> {
            Err(PrivateSettingsBackendError::BackendUnavailable)
        }
    }

    fn new_bridge() -> CoreServicesRuntimeBridge<UnusedSettings> {
        CoreServicesRuntimeBridge::new(
            UnusedSettings,
            HealthSnapshot {
                supervisor_generation: 1,
                desired_workloads: 0,
                workload_backend: "test".into(),
            },
        )
    }

    fn bridge_call(
        bridge: &mut impl CanonicalRuntimeBridge<
            RuntimeContext = AuthorizedWindowsSession,
            BrokerRequest = (AuthorizedRequestContext<AppSessionContext>, BrokerRequest),
        >,
        session: &AuthorizedWindowsSession,
        operation: u32,
        request_id: &str,
        payload: Value,
    ) -> Result<Value, PipeBrokerFault> {
        let context = bridge.context_for(session)?;
        let request = bridge.request_for(
            &context,
            request_id,
            operation,
            &payload,
            Instant::now() + Duration::from_secs(5),
        )?;
        bridge.dispatch(&context, &request, Instant::now() + Duration::from_secs(5))
    }

    #[test]
    fn core_runtime_bridge_routes_all_log_operations_and_keeps_absent_route_unavailable() {
        let authorized = session(
            &[
                APPEND_GRANT,
                SEQUENCED_APPEND_GRANT,
                HEAD_GRANT,
                TAIL_GRANT,
                EXPORT_GRANT,
            ],
            &[LOG_APPEND_CAPABILITY, LOG_READ_CAPABILITY],
        );
        let mut bridge = new_bridge().with_windows_log_backend(MemoryWindowsLogBackend::default());

        let append = bridge_call(
            &mut bridge,
            &authorized,
            APPEND_GRANT,
            &id(10),
            json!({"stream":"stderr","payload":[111,107]}),
        )
        .unwrap();
        assert_eq!(append["sequence"], 1);

        let tail = bridge_call(
            &mut bridge,
            &authorized,
            TAIL_GRANT,
            &id(11),
            json!({"stream":"stderr","after_sequence":0,"limit":4}),
        )
        .unwrap();
        assert_eq!(tail["entries"][0]["payload"], json!([111, 107]));

        let export = bridge_call(
            &mut bridge,
            &authorized,
            EXPORT_GRANT,
            &id(12),
            json!({"stream":"stderr","after_sequence":0,"limit":4}),
        )
        .unwrap();
        assert_eq!(export["stream"], "stderr");
        assert_eq!(export["records"], 1);
        assert!(!export["sha256"].as_str().unwrap().is_empty());

        let append_only = session(&[APPEND_GRANT], &[LOG_APPEND_CAPABILITY]);
        let head = bridge_call(
            &mut bridge,
            &append_only,
            HEAD_GRANT,
            &id(15),
            json!({"stream":"stderr"}),
        )
        .unwrap();
        assert_eq!(head["latest_sequence"], 1);
        let second = bridge_call(
            &mut bridge,
            &append_only,
            SEQUENCED_APPEND_GRANT,
            &id(16),
            json!({"stream":"stderr","expected_previous_sequence":1,"payload":[111,107]}),
        )
        .unwrap();
        assert_eq!(second["sequence"], 2);
        let second_replay = bridge_call(
            &mut bridge,
            &append_only,
            SEQUENCED_APPEND_GRANT,
            &id(16),
            json!({"stream":"stderr","expected_previous_sequence":1,"payload":[111,107]}),
        )
        .unwrap();
        assert_eq!(second_replay["sequence"], 2);
        assert_eq!(second_replay["replayed"], true);
        let third = bridge_call(
            &mut bridge,
            &append_only,
            SEQUENCED_APPEND_GRANT,
            &id(17),
            json!({"stream":"stderr","expected_previous_sequence":2,"payload":[111,107]}),
        )
        .unwrap();
        assert_eq!(third["sequence"], 3);
        assert_ne!(second["sequence"], third["sequence"]);
        assert_eq!(
            bridge_call(
                &mut bridge,
                &append_only,
                SEQUENCED_APPEND_GRANT,
                &id(18),
                json!({"stream":"stderr","expected_previous_sequence":1,"payload":[111,107]}),
            ),
            Err(PipeBrokerFault::Conflict)
        );
        let latest_head = bridge_call(
            &mut bridge,
            &append_only,
            HEAD_GRANT,
            &id(19),
            json!({"stream":"stderr"}),
        )
        .unwrap();
        assert_eq!(latest_head["latest_sequence"], 3);

        let missing_capability = session(&[APPEND_GRANT], &[]);
        let calls = Arc::new(AtomicUsize::new(0));
        let mut counting_bridge =
            new_bridge().with_windows_log_backend(CountingBackend(calls.clone()));
        let context = counting_bridge.context_for(&missing_capability).unwrap();
        assert_eq!(
            counting_bridge.request_for(
                &context,
                &id(13),
                APPEND_GRANT,
                &json!({"stream":"stderr","payload":[1]}),
                Instant::now() + Duration::from_secs(5),
            ),
            Err(PipeBrokerFault::Denied)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let mut absent_bridge = new_bridge();
        assert_eq!(
            bridge_call(
                &mut absent_bridge,
                &authorized,
                APPEND_GRANT,
                &id(14),
                json!({"stream":"stderr","payload":[1]}),
            ),
            Err(PipeBrokerFault::Unavailable)
        );
    }
}
