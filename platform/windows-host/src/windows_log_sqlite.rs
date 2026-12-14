//! Durable bounded SQLite implementation of the Windows app log provider.
//!
//! The configured database is host-owned state. This provider persists append
//! receipts, rate events, retention metadata, and dropped counters in one
//! immediate transaction per append. It does not collect OS event logs or
//! establish physical power-loss durability.

use super::*;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DB_SCHEMA_VERSION: i64 = 2;
const LOG_META_FORMAT: i64 = 1;
const DB_MAX_BYTES: u64 = 64 * 1024 * 1024;
const DB_MAX_ROW_BYTES: i32 = MAX_LOG_RECORD_BYTES as i32 + 4096;
const RATE_WINDOW_MS: i64 = 60_000;
const LOG_DB_SCHEMA: &[(&str, &str)] = &[
    (
        "log_apps",
        "CREATE TABLE log_apps (owner TEXT NOT NULL, app_instance TEXT NOT NULL, dropped_records INTEGER NOT NULL DEFAULT 0 CHECK(dropped_records>=0), dropped_bytes INTEGER NOT NULL DEFAULT 0 CHECK(dropped_bytes>=0), PRIMARY KEY(owner,app_instance)) WITHOUT ROWID",
    ),
    (
        "log_meta",
        "CREATE TABLE log_meta (singleton INTEGER NOT NULL PRIMARY KEY CHECK(singleton=1), format INTEGER NOT NULL CHECK(format=1)) WITHOUT ROWID",
    ),
    (
        "log_rate_events",
        "CREATE TABLE log_rate_events (event_id INTEGER PRIMARY KEY, owner TEXT NOT NULL, app_instance TEXT NOT NULL, occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms>=0), bytes INTEGER NOT NULL CHECK(bytes>=0))",
    ),
    (
        "log_receipts",
        "CREATE TABLE log_receipts (owner TEXT NOT NULL, app_instance TEXT NOT NULL, stream TEXT NOT NULL, request_id TEXT NOT NULL, fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32), sequence INTEGER NOT NULL CHECK(sequence>0), digest TEXT NOT NULL CHECK(length(digest)=64), PRIMARY KEY(owner,app_instance,stream,request_id)) WITHOUT ROWID",
    ),
    (
        "log_records",
        "CREATE TABLE log_records (owner TEXT NOT NULL, app_instance TEXT NOT NULL, stream TEXT NOT NULL, sequence INTEGER NOT NULL CHECK(sequence>0), digest TEXT NOT NULL CHECK(length(digest)=64), payload BLOB NOT NULL CHECK(length(payload)<=8192), PRIMARY KEY(owner,app_instance,stream,sequence)) WITHOUT ROWID",
    ),
    (
        "log_streams",
        "CREATE TABLE log_streams (owner TEXT NOT NULL, app_instance TEXT NOT NULL, stream TEXT NOT NULL, next_sequence INTEGER NOT NULL CHECK(next_sequence>0), first_available_sequence INTEGER NOT NULL CHECK(first_available_sequence>0), PRIMARY KEY(owner,app_instance,stream)) WITHOUT ROWID",
    ),
    (
        "log_sequenced_receipts",
        "CREATE TABLE log_sequenced_receipts (owner TEXT NOT NULL, app_instance TEXT NOT NULL, stream TEXT NOT NULL, request_id TEXT NOT NULL, expected_previous_sequence INTEGER NOT NULL CHECK(expected_previous_sequence>=0), fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32), sequence INTEGER NOT NULL CHECK(sequence>0), digest TEXT NOT NULL CHECK(length(digest)=64), PRIMARY KEY(owner,app_instance,stream)) WITHOUT ROWID",
    ),
];

/// Persistent Windows log store. The path must be selected by trusted host
/// configuration and pass the same owner, DACL, ancestor, and reparse checks
/// as the Windows private-settings database.
pub struct SqliteWindowsLogBackend {
    connection: Connection,
    limits: WindowsLogLimits,
    _path_lease: crate::SqliteDatabasePathLease,
}

impl SqliteWindowsLogBackend {
    /// Open a database with the default bounded host limits.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, PipeBrokerFault> {
        Self::open_with_limits(path, WindowsLogLimits::default())
    }

    /// Open a database with explicit host ceilings. Per-session limits are
    /// intersected with these ceilings for every append.
    pub fn open_with_limits(
        path: impl AsRef<Path>,
        limits: WindowsLogLimits,
    ) -> Result<Self, PipeBrokerFault> {
        validate_host_limits(limits)?;
        let path = path.as_ref();
        let (path_lease, existed) =
            crate::pin_sqlite_database_path(path, true).map_err(|_| PipeBrokerFault::Denied)?;
        let metadata = fs::metadata(path).map_err(|_| PipeBrokerFault::Unavailable)?;
        if existed && (!metadata.is_file() || metadata.len() == 0 || metadata.len() > DB_MAX_BYTES)
        {
            return Err(PipeBrokerFault::Unavailable);
        }
        let mut connection = Connection::open(path).map_err(map_sqlite_error)?;
        connection
            .busy_timeout(Duration::from_secs(2))
            .map_err(map_sqlite_error)?;
        connection
            .set_limit(
                rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH,
                DB_MAX_ROW_BYTES,
            )
            .map_err(map_sqlite_error)?;
        connection
            .execute_batch(
                "PRAGMA foreign_keys=ON;
                 PRAGMA journal_mode=WAL;
                 PRAGMA synchronous=FULL;
                 PRAGMA trusted_schema=OFF;",
            )
            .map_err(map_sqlite_error)?;

        if existed {
            migrate_and_validate_database(&mut connection)?;
        } else {
            let transaction = connection
                .unchecked_transaction()
                .map_err(map_sqlite_error)?;
            for (_, schema) in LOG_DB_SCHEMA {
                transaction
                    .execute_batch(schema)
                    .map_err(map_sqlite_error)?;
            }
            transaction
                .execute(
                    "INSERT INTO log_meta(singleton,format) VALUES(1,?1)",
                    params![LOG_META_FORMAT],
                )
                .map_err(map_sqlite_error)?;
            transaction
                .pragma_update(None, "user_version", DB_SCHEMA_VERSION)
                .map_err(map_sqlite_error)?;
            transaction.commit().map_err(map_sqlite_error)?;
        }
        enforce_database_size(&connection)?;
        let journal_mode: String = connection
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .map_err(map_sqlite_error)?;
        let synchronous: i64 = connection
            .query_row("PRAGMA synchronous", [], |row| row.get(0))
            .map_err(map_sqlite_error)?;
        if !journal_mode.eq_ignore_ascii_case("wal") || synchronous != 2 {
            return Err(PipeBrokerFault::Unavailable);
        }
        crate::validate_settings_database_path(path, false).map_err(|_| PipeBrokerFault::Denied)?;
        crate::check_settings_sidecar(path, "-wal", false).map_err(|_| PipeBrokerFault::Denied)?;
        crate::check_settings_sidecar(path, "-shm", false).map_err(|_| PipeBrokerFault::Denied)?;
        Ok(Self {
            connection,
            limits,
            _path_lease: path_lease,
        })
    }
}

impl WindowsLogBackend for SqliteWindowsLogBackend {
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
        let effective_limits = session_limits.intersect(SessionLogLimits {
            max_record_bytes: self.limits.max_record_bytes,
            max_records_per_minute: self.limits.max_records_per_minute,
            max_total_bytes_per_minute: self.limits.max_bytes_per_minute,
        });
        let now_ms = now_millis()?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_error)?;

        let fingerprint = append_fingerprint(
            &StreamKey(owner.to_owned(), app_instance.to_owned(), stream.to_owned()),
            request_id,
            payload,
        );
        if let Some((stored_fingerprint, sequence, digest)) = transaction
            .query_row(
                "SELECT fingerprint,sequence,digest FROM log_receipts WHERE owner=?1 AND app_instance=?2 AND stream=?3 AND request_id=?4",
                params![owner, app_instance, stream, request_id],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, u64>(1)?, row.get::<_, String>(2)?)),
            )
            .optional()
            .map_err(map_sqlite_error)?
        {
            if stored_fingerprint.as_slice() != fingerprint {
                return Err(PipeBrokerFault::Conflict);
            }
            transaction.commit().map_err(map_sqlite_error)?;
            return Ok(WindowsLogReceipt {
                sequence,
                digest,
                replayed: true,
            });
        }

        ensure_app_scope(&transaction, owner, app_instance)?;
        transaction
            .execute(
                "DELETE FROM log_rate_events WHERE owner=?1 AND app_instance=?2 AND occurred_at_ms<=?3",
                params![owner, app_instance, now_ms.saturating_sub(RATE_WINDOW_MS)],
            )
            .map_err(map_sqlite_error)?;

        if payload.len() > effective_limits.max_record_bytes {
            return reject_for_capacity(transaction, owner, app_instance, payload.len());
        }
        let receipt_count: u64 = transaction
            .query_row("SELECT count(*) FROM log_receipts", [], |row| row.get(0))
            .map_err(map_sqlite_error)?;
        if receipt_count >= MAX_LOG_RECEIPTS as u64 {
            return reject_for_capacity(transaction, owner, app_instance, payload.len());
        }
        let (event_count, used_bytes): (u64, u64) = transaction
            .query_row(
                "SELECT count(*),COALESCE(sum(bytes),0) FROM log_rate_events WHERE owner=?1 AND app_instance=?2",
                params![owner, app_instance],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(map_sqlite_error)?;
        if event_count >= effective_limits.max_records_per_minute as u64
            || used_bytes.saturating_add(payload.len() as u64)
                > effective_limits.max_total_bytes_per_minute as u64
        {
            return reject_for_capacity(transaction, owner, app_instance, payload.len());
        }

        let stream_exists: bool = transaction
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM log_streams WHERE owner=?1 AND app_instance=?2 AND stream=?3)",
                params![owner, app_instance, stream],
                |row| row.get(0),
            )
            .map_err(map_sqlite_error)?;
        if !stream_exists {
            let stream_count: u64 = transaction
                .query_row("SELECT count(*) FROM log_streams", [], |row| row.get(0))
                .map_err(map_sqlite_error)?;
            if stream_count >= MAX_LOG_STREAMS as u64 {
                return reject_for_capacity(transaction, owner, app_instance, payload.len());
            }
        }

        let stored_bytes: u64 = transaction
            .query_row(
                "SELECT COALESCE(sum(length(payload)),0) FROM log_records",
                [],
                |row| row.get(0),
            )
            .map_err(map_sqlite_error)?;
        let record_count: u64 = if stream_exists {
            transaction
                .query_row(
                    "SELECT count(*) FROM log_records WHERE owner=?1 AND app_instance=?2 AND stream=?3",
                    params![owner, app_instance, stream],
                    |row| row.get(0),
                )
                .map_err(map_sqlite_error)?
        } else {
            0
        };
        let evict_count = record_count
            .saturating_add(1)
            .saturating_sub(self.limits.retention_per_stream as u64);
        let evicted_bytes: u64 = if evict_count > 0 {
            transaction
                .query_row(
                    "SELECT COALESCE(sum(length(payload)),0) FROM (SELECT payload FROM log_records WHERE owner=?1 AND app_instance=?2 AND stream=?3 ORDER BY sequence LIMIT ?4)",
                    params![owner, app_instance, stream, evict_count],
                    |row| row.get(0),
                )
                .map_err(map_sqlite_error)?
        } else {
            0
        };
        if stored_bytes
            .saturating_sub(evicted_bytes)
            .saturating_add(payload.len() as u64)
            > MAX_LOG_STORED_BYTES as u64
        {
            return reject_for_capacity(transaction, owner, app_instance, payload.len());
        }

        let sequence: u64 = if let Some(sequence) = transaction
            .query_row(
                "SELECT next_sequence FROM log_streams WHERE owner=?1 AND app_instance=?2 AND stream=?3",
                params![owner, app_instance, stream],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_sqlite_error)?
        {
            sequence
        } else {
            1
        };
        let next_sequence = sequence
            .checked_add(1)
            .ok_or(PipeBrokerFault::ResourceExhausted)?;
        let digest = hex(&Sha256::digest(payload));
        if stream_exists {
            transaction
                .execute(
                    "UPDATE log_streams SET next_sequence=?4 WHERE owner=?1 AND app_instance=?2 AND stream=?3",
                    params![owner, app_instance, stream, next_sequence],
                )
                .map_err(map_sqlite_error)?;
        } else {
            transaction
                .execute(
                    "INSERT INTO log_streams(owner,app_instance,stream,next_sequence,first_available_sequence) VALUES(?1,?2,?3,?4,1)",
                    params![owner, app_instance, stream, next_sequence],
                )
                .map_err(map_sqlite_error)?;
        }
        transaction
            .execute(
                "INSERT INTO log_records(owner,app_instance,stream,sequence,digest,payload) VALUES(?1,?2,?3,?4,?5,?6)",
                params![owner, app_instance, stream, sequence, digest, payload],
            )
            .map_err(map_sqlite_error)?;
        let excess = sequence.saturating_sub(self.limits.retention_per_stream as u64);
        if excess > 0 {
            transaction
                .execute(
                    "DELETE FROM log_records WHERE owner=?1 AND app_instance=?2 AND stream=?3 AND sequence<=?4",
                    params![owner, app_instance, stream, excess],
                )
                .map_err(map_sqlite_error)?;
        }
        let first_available: u64 = transaction
            .query_row(
                "SELECT COALESCE(min(sequence),1) FROM log_records WHERE owner=?1 AND app_instance=?2 AND stream=?3",
                params![owner, app_instance, stream],
                |row| row.get(0),
            )
            .map_err(map_sqlite_error)?;
        transaction
            .execute(
                "UPDATE log_streams SET first_available_sequence=?4 WHERE owner=?1 AND app_instance=?2 AND stream=?3",
                params![owner, app_instance, stream, first_available],
            )
            .map_err(map_sqlite_error)?;
        transaction
            .execute(
                "INSERT INTO log_rate_events(owner,app_instance,occurred_at_ms,bytes) VALUES(?1,?2,?3,?4)",
                params![owner, app_instance, now_ms, payload.len() as u64],
            )
            .map_err(map_sqlite_error)?;
        transaction
            .execute(
                "INSERT INTO log_receipts(owner,app_instance,stream,request_id,fingerprint,sequence,digest) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![owner, app_instance, stream, request_id, fingerprint.as_slice(), sequence, digest],
            )
            .map_err(map_sqlite_error)?;
        transaction.commit().map_err(map_sqlite_error)?;
        Ok(WindowsLogReceipt {
            sequence,
            digest,
            replayed: false,
        })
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
        let effective_limits = session_limits.intersect(SessionLogLimits {
            max_record_bytes: self.limits.max_record_bytes,
            max_records_per_minute: self.limits.max_records_per_minute,
            max_total_bytes_per_minute: self.limits.max_bytes_per_minute,
        });
        let now_ms = now_millis()?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_error)?;

        let current_sequence: u64 = transaction
            .query_row(
                "SELECT next_sequence-1 FROM log_streams WHERE owner=?1 AND app_instance=?2 AND stream=?3",
                params![owner, app_instance, stream],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_sqlite_error)?
            .unwrap_or(0);
        let fingerprint = sequenced_fingerprint(
            owner,
            app_instance,
            stream,
            request_id,
            expected_previous_sequence,
            payload,
        );
        let latest: Option<(String, u64, Vec<u8>, u64, String)> = transaction
            .query_row(
                "SELECT request_id,expected_previous_sequence,fingerprint,sequence,digest FROM log_sequenced_receipts WHERE owner=?1 AND app_instance=?2 AND stream=?3",
                params![owner, app_instance, stream],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
            )
            .optional()
            .map_err(map_sqlite_error)?;

        if expected_previous_sequence < current_sequence {
            let is_latest_retry =
                expected_previous_sequence.checked_add(1) == Some(current_sequence);
            if let Some((stored_id, stored_previous, stored_fingerprint, sequence, digest)) = latest
            {
                if is_latest_retry
                    && stored_previous == expected_previous_sequence
                    && stored_id == request_id
                    && stored_fingerprint.as_slice() == fingerprint
                    && sequence == current_sequence
                {
                    transaction.commit().map_err(map_sqlite_error)?;
                    return Ok(WindowsLogReceipt {
                        sequence,
                        digest,
                        replayed: true,
                    });
                }
            }
            return Err(PipeBrokerFault::Conflict);
        }
        if expected_previous_sequence > current_sequence
            || latest
                .as_ref()
                .is_some_and(|(stored_id, ..)| stored_id == request_id)
        {
            return Err(PipeBrokerFault::Conflict);
        }

        ensure_app_scope(&transaction, owner, app_instance)?;
        transaction
            .execute(
                "DELETE FROM log_rate_events WHERE owner=?1 AND app_instance=?2 AND occurred_at_ms<=?3",
                params![owner, app_instance, now_ms.saturating_sub(RATE_WINDOW_MS)],
            )
            .map_err(map_sqlite_error)?;
        if payload.len() > effective_limits.max_record_bytes {
            return reject_for_capacity(transaction, owner, app_instance, payload.len());
        }
        let (event_count, used_rate_bytes): (u64, u64) = transaction
            .query_row(
                "SELECT count(*),COALESCE(sum(bytes),0) FROM log_rate_events WHERE owner=?1 AND app_instance=?2",
                params![owner, app_instance],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(map_sqlite_error)?;
        if event_count >= effective_limits.max_records_per_minute as u64
            || used_rate_bytes.saturating_add(payload.len() as u64)
                > effective_limits.max_total_bytes_per_minute as u64
        {
            return reject_for_capacity(transaction, owner, app_instance, payload.len());
        }

        let stream_exists = current_sequence != 0;
        if !stream_exists {
            let stream_count: u64 = transaction
                .query_row("SELECT count(*) FROM log_streams", [], |row| row.get(0))
                .map_err(map_sqlite_error)?;
            if stream_count >= MAX_LOG_STREAMS as u64 {
                return reject_for_capacity(transaction, owner, app_instance, payload.len());
            }
        }
        let stored_bytes: u64 = transaction
            .query_row(
                "SELECT COALESCE(sum(length(payload)),0) FROM log_records",
                [],
                |row| row.get(0),
            )
            .map_err(map_sqlite_error)?;
        let record_count: u64 = if stream_exists {
            transaction
                .query_row(
                    "SELECT count(*) FROM log_records WHERE owner=?1 AND app_instance=?2 AND stream=?3",
                    params![owner, app_instance, stream],
                    |row| row.get(0),
                )
                .map_err(map_sqlite_error)?
        } else {
            0
        };
        let evict_count = record_count
            .saturating_add(1)
            .saturating_sub(self.limits.retention_per_stream as u64);
        let evicted_bytes: u64 = if evict_count > 0 {
            transaction
                .query_row(
                    "SELECT COALESCE(sum(length(payload)),0) FROM (SELECT payload FROM log_records WHERE owner=?1 AND app_instance=?2 AND stream=?3 ORDER BY sequence LIMIT ?4)",
                    params![owner, app_instance, stream, evict_count],
                    |row| row.get(0),
                )
                .map_err(map_sqlite_error)?
        } else {
            0
        };
        if stored_bytes
            .saturating_sub(evicted_bytes)
            .saturating_add(payload.len() as u64)
            > MAX_LOG_STORED_BYTES as u64
        {
            return reject_for_capacity(transaction, owner, app_instance, payload.len());
        }

        let sequence = current_sequence
            .checked_add(1)
            .ok_or(PipeBrokerFault::ResourceExhausted)?;
        let next_sequence = sequence
            .checked_add(1)
            .ok_or(PipeBrokerFault::ResourceExhausted)?;
        let digest = hex(&Sha256::digest(payload));
        if stream_exists {
            transaction
                .execute(
                    "UPDATE log_streams SET next_sequence=?4 WHERE owner=?1 AND app_instance=?2 AND stream=?3",
                    params![owner, app_instance, stream, next_sequence],
                )
                .map_err(map_sqlite_error)?;
        } else {
            transaction
                .execute(
                    "INSERT INTO log_streams(owner,app_instance,stream,next_sequence,first_available_sequence) VALUES(?1,?2,?3,?4,1)",
                    params![owner, app_instance, stream, next_sequence],
                )
                .map_err(map_sqlite_error)?;
        }
        transaction
            .execute(
                "INSERT INTO log_records(owner,app_instance,stream,sequence,digest,payload) VALUES(?1,?2,?3,?4,?5,?6)",
                params![owner, app_instance, stream, sequence, digest, payload],
            )
            .map_err(map_sqlite_error)?;
        let excess = sequence.saturating_sub(self.limits.retention_per_stream as u64);
        if excess > 0 {
            transaction
                .execute(
                    "DELETE FROM log_records WHERE owner=?1 AND app_instance=?2 AND stream=?3 AND sequence<=?4",
                    params![owner, app_instance, stream, excess],
                )
                .map_err(map_sqlite_error)?;
        }
        let first_available: u64 = transaction
            .query_row(
                "SELECT COALESCE(min(sequence),1) FROM log_records WHERE owner=?1 AND app_instance=?2 AND stream=?3",
                params![owner, app_instance, stream],
                |row| row.get(0),
            )
            .map_err(map_sqlite_error)?;
        transaction
            .execute(
                "UPDATE log_streams SET first_available_sequence=?4 WHERE owner=?1 AND app_instance=?2 AND stream=?3",
                params![owner, app_instance, stream, first_available],
            )
            .map_err(map_sqlite_error)?;
        transaction
            .execute(
                "INSERT INTO log_rate_events(owner,app_instance,occurred_at_ms,bytes) VALUES(?1,?2,?3,?4)",
                params![owner, app_instance, now_ms, payload.len() as u64],
            )
            .map_err(map_sqlite_error)?;
        transaction
            .execute(
                "INSERT INTO log_sequenced_receipts(owner,app_instance,stream,request_id,expected_previous_sequence,fingerprint,sequence,digest) VALUES(?1,?2,?3,?4,?5,?6,?7,?8) ON CONFLICT(owner,app_instance,stream) DO UPDATE SET request_id=excluded.request_id,expected_previous_sequence=excluded.expected_previous_sequence,fingerprint=excluded.fingerprint,sequence=excluded.sequence,digest=excluded.digest",
                params![owner, app_instance, stream, request_id, expected_previous_sequence, fingerprint.as_slice(), sequence, digest],
            )
            .map_err(map_sqlite_error)?;
        transaction.commit().map_err(map_sqlite_error)?;
        Ok(WindowsLogReceipt {
            sequence,
            digest,
            replayed: false,
        })
    }

    fn append_head(
        &mut self,
        owner: &str,
        app_instance: &str,
        stream: &str,
    ) -> Result<u64, PipeBrokerFault> {
        validate_scope(owner, app_instance, stream)?;
        self.connection
            .query_row(
                "SELECT next_sequence-1 FROM log_streams WHERE owner=?1 AND app_instance=?2 AND stream=?3",
                params![owner, app_instance, stream],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_sqlite_error)
            .map(|sequence: Option<u64>| sequence.unwrap_or(0))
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
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(map_sqlite_error)?;
        let dropped = dropped_counts(&transaction, owner, app_instance)?;
        let state: Option<(u64, u64)> = transaction
            .query_row(
                "SELECT next_sequence,first_available_sequence FROM log_streams WHERE owner=?1 AND app_instance=?2 AND stream=?3",
                params![owner, app_instance, stream],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(map_sqlite_error)?;
        let Some((next_sequence, first_available_sequence)) = state else {
            if after_sequence != 0 {
                return Err(PipeBrokerFault::InvalidRequest);
            }
            transaction.commit().map_err(map_sqlite_error)?;
            return Ok(WindowsLogPage {
                first_available_sequence: 1,
                latest_sequence: 0,
                next_sequence: 0,
                has_gap: false,
                has_more: false,
                dropped_records: dropped.0,
                dropped_bytes: dropped.1,
                entries: Vec::new(),
            });
        };
        let latest_sequence = next_sequence
            .checked_sub(1)
            .ok_or(PipeBrokerFault::Unavailable)?;
        if after_sequence > latest_sequence {
            return Err(PipeBrokerFault::InvalidRequest);
        }
        let has_gap = after_sequence.saturating_add(1) < first_available_sequence;
        let cursor = if has_gap {
            first_available_sequence - 1
        } else {
            after_sequence
        };
        let mut statement = transaction
            .prepare(
                "SELECT sequence,digest,payload FROM log_records WHERE owner=?1 AND app_instance=?2 AND stream=?3 AND sequence>?4 ORDER BY sequence LIMIT ?5",
            )
            .map_err(map_sqlite_error)?;
        let mut rows = statement
            .query(params![
                owner,
                app_instance,
                stream,
                cursor,
                (limit + 1) as u64
            ])
            .map_err(map_sqlite_error)?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next().map_err(map_sqlite_error)? {
            entries.push(WindowsLogRecord {
                sequence: row.get(0).map_err(map_sqlite_error)?,
                digest: row.get(1).map_err(map_sqlite_error)?,
                payload: row.get(2).map_err(map_sqlite_error)?,
            });
        }
        drop(rows);
        drop(statement);
        let has_more = entries.len() > limit;
        entries.truncate(limit);
        let next_sequence = entries
            .last()
            .map(|entry| entry.sequence)
            .unwrap_or(after_sequence);
        transaction.commit().map_err(map_sqlite_error)?;
        Ok(WindowsLogPage {
            first_available_sequence,
            latest_sequence,
            next_sequence,
            has_gap,
            has_more,
            dropped_records: dropped.0,
            dropped_bytes: dropped.1,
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

fn validate_host_limits(limits: WindowsLogLimits) -> Result<(), PipeBrokerFault> {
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
    Ok(())
}

fn ensure_app_scope(
    transaction: &Transaction<'_>,
    owner: &str,
    app_instance: &str,
) -> Result<(), PipeBrokerFault> {
    let exists: bool = transaction
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM log_apps WHERE owner=?1 AND app_instance=?2)",
            params![owner, app_instance],
            |row| row.get(0),
        )
        .map_err(map_sqlite_error)?;
    if exists {
        return Ok(());
    }
    let count: u64 = transaction
        .query_row("SELECT count(*) FROM log_apps", [], |row| row.get(0))
        .map_err(map_sqlite_error)?;
    if count >= MAX_LOG_APP_SCOPES as u64 {
        return Err(PipeBrokerFault::ResourceExhausted);
    }
    transaction
        .execute(
            "INSERT INTO log_apps(owner,app_instance) VALUES(?1,?2)",
            params![owner, app_instance],
        )
        .map_err(map_sqlite_error)?;
    Ok(())
}

fn reject_for_capacity<T>(
    transaction: Transaction<'_>,
    owner: &str,
    app_instance: &str,
    payload_bytes: usize,
) -> Result<T, PipeBrokerFault> {
    transaction
        .execute(
            "UPDATE log_apps SET dropped_records=dropped_records+1,dropped_bytes=dropped_bytes+?3 WHERE owner=?1 AND app_instance=?2",
            params![owner, app_instance, payload_bytes as u64],
        )
        .map_err(map_sqlite_error)?;
    transaction.commit().map_err(map_sqlite_error)?;
    Err(PipeBrokerFault::ResourceExhausted)
}

fn dropped_counts(
    connection: &Connection,
    owner: &str,
    app_instance: &str,
) -> Result<(u64, u64), PipeBrokerFault> {
    connection
        .query_row(
            "SELECT dropped_records,dropped_bytes FROM log_apps WHERE owner=?1 AND app_instance=?2",
            params![owner, app_instance],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map(|value| value.unwrap_or((0, 0)))
        .map_err(map_sqlite_error)
}

fn now_millis() -> Result<i64, PipeBrokerFault> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| PipeBrokerFault::Unavailable)?
        .as_millis();
    i64::try_from(millis).map_err(|_| PipeBrokerFault::Unavailable)
}

fn sequenced_fingerprint(
    owner: &str,
    app_instance: &str,
    stream: &str,
    request_id: &str,
    expected_previous_sequence: u64,
    payload: &[u8],
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"ozmaos-windows-log-append-sequenced-v1\0");
    for part in [owner, app_instance, stream, request_id] {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part.as_bytes());
    }
    digest.update(expected_previous_sequence.to_be_bytes());
    digest.update((payload.len() as u64).to_be_bytes());
    digest.update(payload);
    digest.finalize().into()
}

fn enforce_database_size(connection: &Connection) -> Result<(), PipeBrokerFault> {
    let page_size: u64 = connection
        .query_row("PRAGMA page_size", [], |row| row.get(0))
        .map_err(map_sqlite_error)?;
    if page_size == 0 {
        return Err(PipeBrokerFault::Unavailable);
    }
    let max_pages = DB_MAX_BYTES / page_size;
    connection
        .pragma_update(None, "max_page_count", max_pages)
        .map_err(map_sqlite_error)?;
    let page_count: u64 = connection
        .query_row("PRAGMA page_count", [], |row| row.get(0))
        .map_err(map_sqlite_error)?;
    if page_count > max_pages {
        return Err(PipeBrokerFault::ResourceExhausted);
    }
    Ok(())
}

fn migrate_and_validate_database(connection: &mut Connection) -> Result<(), PipeBrokerFault> {
    let version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(map_sqlite_error)?;
    if version == 1 {
        validate_schema(connection, &LOG_DB_SCHEMA[..LOG_DB_SCHEMA.len() - 1])?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_error)?;
        transaction
            .execute_batch(LOG_DB_SCHEMA[LOG_DB_SCHEMA.len() - 1].1)
            .map_err(map_sqlite_error)?;
        transaction
            .execute_batch("PRAGMA user_version=2")
            .map_err(map_sqlite_error)?;
        transaction.commit().map_err(map_sqlite_error)?;
    } else if version != DB_SCHEMA_VERSION {
        return Err(PipeBrokerFault::Unavailable);
    }
    validate_schema(connection, LOG_DB_SCHEMA)
}

fn validate_schema(
    connection: &Connection,
    schema: &[(&str, &str)],
) -> Result<(), PipeBrokerFault> {
    let integrity: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(map_sqlite_error)?;
    if integrity != "ok" {
        return Err(PipeBrokerFault::Unavailable);
    }
    let mut statement = connection
        .prepare(
            "SELECT type,name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .map_err(map_sqlite_error)?;
    let actual = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })
        .map_err(map_sqlite_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_sqlite_error)?;
    if actual.len() != schema.len()
        || schema.iter().any(|(expected_name, expected_sql)| {
            !actual.iter().any(|(kind, name, sql)| {
                kind == "table"
                    && name == expected_name
                    && sql.as_deref().is_some_and(|value| {
                        crate::normalize_schema_sql(value)
                            == crate::normalize_schema_sql(expected_sql)
                    })
            })
        })
    {
        return Err(PipeBrokerFault::Unavailable);
    }
    connection
        .query_row("SELECT format FROM log_meta WHERE singleton=1", [], |row| {
            row.get::<_, i64>(0)
        })
        .map_err(map_sqlite_error)
        .and_then(|format| {
            if format == LOG_META_FORMAT {
                Ok(())
            } else {
                Err(PipeBrokerFault::Unavailable)
            }
        })
}

fn map_sqlite_error(error: rusqlite::Error) -> PipeBrokerFault {
    match error {
        rusqlite::Error::SqliteFailure(code, _) => match code.code {
            rusqlite::ErrorCode::DatabaseCorrupt
            | rusqlite::ErrorCode::NotADatabase
            | rusqlite::ErrorCode::SchemaChanged => PipeBrokerFault::Unavailable,
            rusqlite::ErrorCode::DiskFull | rusqlite::ErrorCode::TooBig => {
                PipeBrokerFault::ResourceExhausted
            }
            rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked => {
                PipeBrokerFault::Unavailable
            }
            rusqlite::ErrorCode::ConstraintViolation => PipeBrokerFault::Conflict,
            _ => PipeBrokerFault::Unavailable,
        },
        rusqlite::Error::InvalidQuery
        | rusqlite::Error::FromSqlConversionFailure(..)
        | rusqlite::Error::IntegralValueOutOfRange(..) => PipeBrokerFault::Unavailable,
        _ => PipeBrokerFault::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::ptr::null_mut;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEST_PATH: AtomicU64 = AtomicU64::new(0);

    struct TestDatabase(PathBuf);

    impl TestDatabase {
        fn new() -> Self {
            let root = std::env::var_os("USERPROFILE")
                .map(PathBuf::from)
                .expect("native Windows test account must provide USERPROFILE");
            assert!(root.is_absolute());
            let sequence = NEXT_TEST_PATH.fetch_add(1, Ordering::Relaxed);
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let directory = root.join(format!(
                ".ozmaos-windows-logs-{}-{sequence}-{nonce}",
                std::process::id()
            ));
            fs::create_dir(&directory).unwrap();
            secure_test_directory(&directory);
            Self(directory.join("logs.sqlite"))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDatabase {
        fn drop(&mut self) {
            if let Some(parent) = self.0.parent() {
                let _ = fs::remove_dir_all(parent);
            }
        }
    }

    fn secure_test_directory(path: &Path) {
        use windows_sys::Win32::Security::Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SetNamedSecurityInfoW, SDDL_REVISION_1,
        };
        use windows_sys::Win32::Security::{
            DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        };

        let user_sid = crate::process_user_sid(unsafe {
            windows_sys::Win32::System::Threading::GetCurrentProcess()
        })
        .unwrap();
        let mut sid_text = null_mut();
        assert_ne!(
            unsafe { ConvertSidToStringSidW(user_sid.as_ptr().cast_mut().cast(), &mut sid_text) },
            0
        );
        let _sid_text = crate::SecurityDescriptorAllocation(sid_text.cast());
        let sid_length = unsafe {
            (0..128)
                .position(|index| *sid_text.add(index) == 0)
                .expect("converted SID must be terminated")
        };
        let sid = String::from_utf16(unsafe { std::slice::from_raw_parts(sid_text, sid_length) })
            .unwrap();
        let sddl = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{sid})");
        let sddl_wide = sddl.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        let mut descriptor = null_mut();
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl_wide.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    null_mut(),
                )
            },
            0
        );
        let allocation = crate::SecurityDescriptorAllocation(descriptor.cast());
        let mut present = 0;
        let mut dacl = null_mut();
        let mut defaulted = 0;
        assert_ne!(
            unsafe {
                crate::GetSecurityDescriptorDacl(
                    descriptor,
                    &mut present,
                    &mut dacl,
                    &mut defaulted,
                )
            },
            0
        );
        assert_ne!(present, 0);
        assert!(!dacl.is_null());
        let path_wide = path
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<_>>();
        let status = unsafe {
            SetNamedSecurityInfoW(
                path_wide.as_ptr(),
                crate::SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        assert_eq!(status, 0);
        drop(allocation);
    }

    fn session_limits() -> SessionLogLimits {
        SessionLogLimits {
            max_record_bytes: MAX_LOG_RECORD_BYTES,
            max_records_per_minute: MAX_LOG_RECORDS_PER_MINUTE,
            max_total_bytes_per_minute: MAX_LOG_BYTES_PER_MINUTE,
        }
    }

    #[test]
    fn sqlite_log_backend_reopens_replays_and_isolates_owner_and_app() {
        let database = TestDatabase::new();
        let mut backend = SqliteWindowsLogBackend::open_with_limits(
            database.path(),
            WindowsLogLimits {
                retention_per_stream: 1,
                ..WindowsLogLimits::default()
            },
        )
        .unwrap();
        let first = backend
            .append(
                "owner-a",
                "app-a",
                "stdout",
                "request-1",
                b"first",
                session_limits(),
            )
            .unwrap();
        assert_eq!(first.sequence, 1);
        drop(backend);

        let mut backend = SqliteWindowsLogBackend::open_with_limits(
            database.path(),
            WindowsLogLimits {
                retention_per_stream: 1,
                ..WindowsLogLimits::default()
            },
        )
        .unwrap();
        let replay = backend
            .append(
                "owner-a",
                "app-a",
                "stdout",
                "request-1",
                b"first",
                session_limits(),
            )
            .unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.sequence, first.sequence);
        assert_eq!(replay.digest, first.digest);
        assert_eq!(
            backend.append(
                "owner-a",
                "app-a",
                "stdout",
                "request-1",
                b"changed",
                session_limits()
            ),
            Err(PipeBrokerFault::Conflict)
        );

        let other_owner = backend
            .append(
                "owner-b",
                "app-a",
                "stdout",
                "request-1",
                b"other",
                session_limits(),
            )
            .unwrap();
        let other_app = backend
            .append(
                "owner-a",
                "app-b",
                "stdout",
                "request-1",
                b"other",
                session_limits(),
            )
            .unwrap();
        assert_eq!(other_owner.sequence, 1);
        assert_eq!(other_app.sequence, 1);

        let second = backend
            .append(
                "owner-a",
                "app-a",
                "stdout",
                "request-2",
                b"second",
                session_limits(),
            )
            .unwrap();
        assert_eq!(second.sequence, 2);
        let page = backend.tail("owner-a", "app-a", "stdout", 0, 8).unwrap();
        assert!(page.has_gap);
        assert_eq!(page.first_available_sequence, 2);
        assert_eq!(page.latest_sequence, 2);
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].payload, b"second");
        assert_eq!(
            backend
                .tail("owner-b", "app-a", "stdout", 0, 8)
                .unwrap()
                .entries[0]
                .payload,
            b"other"
        );
        assert_eq!(
            backend
                .tail("owner-a", "app-b", "stdout", 0, 8)
                .unwrap()
                .entries[0]
                .payload,
            b"other"
        );
    }

    #[test]
    fn sqlite_log_backend_persists_rate_quotas_and_dropped_counters_atomically() {
        let database = TestDatabase::new();
        let host_limits = WindowsLogLimits {
            max_record_bytes: 4,
            max_bytes_per_minute: 5,
            max_records_per_minute: 2,
            retention_per_stream: 8,
        };
        let mut backend =
            SqliteWindowsLogBackend::open_with_limits(database.path(), host_limits).unwrap();
        let first = backend
            .append(
                "owner-a",
                "app-a",
                "stdout",
                "request-1",
                b"1234",
                session_limits(),
            )
            .unwrap();
        assert_eq!(first.sequence, 1);
        let second = backend
            .append(
                "owner-a",
                "app-a",
                "stdout",
                "request-2",
                b"1",
                session_limits(),
            )
            .unwrap();
        assert_eq!(second.sequence, 2);
        assert_eq!(
            backend.append(
                "owner-a",
                "app-a",
                "stdout",
                "request-3",
                b"12",
                session_limits()
            ),
            Err(PipeBrokerFault::ResourceExhausted)
        );
        drop(backend);

        let mut backend =
            SqliteWindowsLogBackend::open_with_limits(database.path(), host_limits).unwrap();
        assert_eq!(
            backend.append(
                "owner-a",
                "app-a",
                "stdout",
                "request-4",
                b"1",
                session_limits()
            ),
            Err(PipeBrokerFault::ResourceExhausted)
        );
        let page = backend.tail("owner-a", "app-a", "stdout", 0, 8).unwrap();
        assert_eq!(page.latest_sequence, 2);
        assert_eq!(page.entries.len(), 2);
        assert_eq!(page.dropped_records, 2);
        assert_eq!(page.dropped_bytes, 3);

        let limited_session = SessionLogLimits {
            max_record_bytes: 1,
            max_records_per_minute: 2,
            max_total_bytes_per_minute: 5,
        };
        assert_eq!(
            backend.append(
                "owner-a",
                "app-b",
                "stdout",
                "request-4",
                b"12",
                limited_session
            ),
            Err(PipeBrokerFault::ResourceExhausted)
        );
        assert_eq!(
            backend
                .tail("owner-a", "app-b", "stdout", 0, 8)
                .unwrap()
                .dropped_bytes,
            2
        );
    }

    #[test]
    fn sequenced_append_replays_latest_and_rejects_stale_after_restart() {
        let database = TestDatabase::new();
        let mut backend = SqliteWindowsLogBackend::open(database.path()).unwrap();
        assert_eq!(backend.append_head("owner-a", "app-a", "stdout"), Ok(0));
        let first = backend
            .append_sequenced(
                "owner-a",
                "app-a",
                "stdout",
                "request-0",
                0,
                b"same payload",
                session_limits(),
            )
            .unwrap();
        assert_eq!(first.sequence, 1);
        assert!(!first.replayed);
        let replay = backend
            .append_sequenced(
                "owner-a",
                "app-a",
                "stdout",
                "request-0",
                0,
                b"same payload",
                session_limits(),
            )
            .unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.sequence, 1);
        let second = backend
            .append_sequenced(
                "owner-a",
                "app-a",
                "stdout",
                "request-1",
                1,
                b"same payload",
                session_limits(),
            )
            .unwrap();
        assert_eq!(second.sequence, 2);
        assert!(!second.replayed);
        assert_eq!(backend.append_head("owner-a", "app-a", "stdout"), Ok(2));
        drop(backend);

        let mut reopened = SqliteWindowsLogBackend::open(database.path()).unwrap();
        let latest_replay = reopened
            .append_sequenced(
                "owner-a",
                "app-a",
                "stdout",
                "request-1",
                1,
                b"same payload",
                session_limits(),
            )
            .unwrap();
        assert!(latest_replay.replayed);
        assert_eq!(latest_replay.sequence, 2);
        assert_eq!(
            reopened.append_sequenced(
                "owner-a",
                "app-a",
                "stdout",
                "request-0",
                0,
                b"same payload",
                session_limits(),
            ),
            Err(PipeBrokerFault::Conflict)
        );
        assert_eq!(
            reopened.append_sequenced(
                "owner-a",
                "app-a",
                "stdout",
                "future",
                9,
                b"same payload",
                session_limits(),
            ),
            Err(PipeBrokerFault::Conflict)
        );
        assert_eq!(
            reopened.append_sequenced(
                "owner-a",
                "app-a",
                "stdout",
                "request-1",
                1,
                b"changed payload",
                session_limits(),
            ),
            Err(PipeBrokerFault::Conflict)
        );
        let page = reopened.tail("owner-a", "app-a", "stdout", 0, 8).unwrap();
        assert_eq!(page.latest_sequence, 2);
        assert_eq!(page.entries.len(), 2);
        assert_eq!(page.entries[0].payload, b"same payload");
        assert_eq!(page.entries[1].payload, b"same payload");
    }

    #[test]
    fn sqlite_sequenced_log_matches_shared_vector_across_reopen() {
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
        let limits = session_limits();
        let database = TestDatabase::new();
        let mut backend = SqliteWindowsLogBackend::open(database.path()).unwrap();
        assert_eq!(
            backend.append_head(owner, app_instance, stream),
            Ok(vector["initial_head"].as_u64().unwrap())
        );
        let append = |backend: &mut SqliteWindowsLogBackend, request: &serde_json::Value| {
            backend.append_sequenced(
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
            let receipt = append(&mut backend, expected).unwrap();
            assert_eq!(receipt.sequence, expected["sequence"]);
            assert_eq!(receipt.replayed, expected["replayed"]);
        }
        for denial in vector["denials"].as_array().unwrap() {
            assert_eq!(denial["result"], "conflict");
            assert_eq!(append(&mut backend, denial), Err(PipeBrokerFault::Conflict));
        }
        let expected_after_denials = &vector["after_denials"];
        let page = backend.tail(owner, app_instance, stream, 0, 8).unwrap();
        assert_eq!(page.latest_sequence, expected_after_denials["head"]);
        let expected_payloads = expected_after_denials["payloads_hex"]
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
        drop(backend);

        let mut reopened = SqliteWindowsLogBackend::open(database.path()).unwrap();
        let durable = &vector["durable_reopen"];
        assert_eq!(
            reopened.append_head(owner, app_instance, stream),
            Ok(durable["head"].as_u64().unwrap())
        );
        let latest = &durable["latest_replay"];
        let latest_receipt = append(&mut reopened, latest).unwrap();
        assert_eq!(latest_receipt.sequence, latest["sequence"]);
        assert_eq!(latest_receipt.replayed, latest["replayed"]);
        let reopened_page = reopened.tail(owner, app_instance, stream, 0, 8).unwrap();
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
    }

    #[test]
    fn sqlite_v2_appends_work_when_v1_receipts_are_at_capacity() {
        let database = TestDatabase::new();
        let mut backend = SqliteWindowsLogBackend::open(database.path()).unwrap();
        backend
            .connection
            .execute(
                "INSERT INTO log_apps(owner,app_instance) VALUES('owner-a','app-a')",
                [],
            )
            .unwrap();
        backend
            .connection
            .execute(
                "INSERT INTO log_streams(owner,app_instance,stream,next_sequence,first_available_sequence) VALUES('owner-a','app-a','stdout',4097,1)",
                [],
            )
            .unwrap();
        for index in 0..MAX_LOG_RECEIPTS {
            backend
                .connection
                .execute(
                    "INSERT INTO log_receipts(owner,app_instance,stream,request_id,fingerprint,sequence,digest) VALUES('owner-a','app-a','legacy',?1,zeroblob(32),1,?2)",
                    params![format!("legacy-{index}"), "0".repeat(64)],
                )
                .unwrap();
        }
        assert_eq!(
            backend.append(
                "owner-a",
                "app-a",
                "legacy",
                "new-legacy",
                b"legacy",
                session_limits(),
            ),
            Err(PipeBrokerFault::ResourceExhausted)
        );
        let receipt = backend
            .append_sequenced(
                "owner-a",
                "app-a",
                "stdout",
                "v2-after-cap",
                4096,
                b"v2",
                session_limits(),
            )
            .unwrap();
        assert_eq!(receipt.sequence, 4097);
        let sequenced_count: u64 = backend
            .connection
            .query_row("SELECT count(*) FROM log_sequenced_receipts", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(sequenced_count, 1);
        let legacy_count: u64 = backend
            .connection
            .query_row("SELECT count(*) FROM log_receipts", [], |row| row.get(0))
            .unwrap();
        assert_eq!(legacy_count, MAX_LOG_RECEIPTS as u64);
        drop(backend);

        let mut reopened = SqliteWindowsLogBackend::open(database.path()).unwrap();
        assert!(
            reopened
                .append_sequenced(
                    "owner-a",
                    "app-a",
                    "stdout",
                    "v2-after-cap",
                    4096,
                    b"v2",
                    session_limits(),
                )
                .unwrap()
                .replayed
        );
    }

    #[test]
    fn sqlite_schema_migration_preserves_legacy_receipts() {
        let database = TestDatabase::new();
        let connection = Connection::open(database.path()).unwrap();
        for (_, schema) in &LOG_DB_SCHEMA[..LOG_DB_SCHEMA.len() - 1] {
            connection.execute_batch(schema).unwrap();
        }
        connection
            .execute("INSERT INTO log_meta(singleton,format) VALUES(1,1)", [])
            .unwrap();
        connection
            .execute(
                "INSERT INTO log_apps(owner,app_instance) VALUES('owner-a','app-a')",
                [],
            )
            .unwrap();
        let digest = hex(&Sha256::digest(b"legacy"));
        connection
            .execute(
                "INSERT INTO log_streams(owner,app_instance,stream,next_sequence,first_available_sequence) VALUES('owner-a','app-a','stdout',2,1)",
                [],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO log_records(owner,app_instance,stream,sequence,digest,payload) VALUES('owner-a','app-a','stdout',1,?1,?2)",
                params![digest, b"legacy".as_slice()],
            )
            .unwrap();
        let fingerprint = append_fingerprint(
            &StreamKey("owner-a".into(), "app-a".into(), "stdout".into()),
            "legacy-request",
            b"legacy",
        );
        connection
            .execute(
                "INSERT INTO log_receipts(owner,app_instance,stream,request_id,fingerprint,sequence,digest) VALUES('owner-a','app-a','stdout','legacy-request',?1,1,?2)",
                params![fingerprint.as_slice(), digest],
            )
            .unwrap();
        connection.execute_batch("PRAGMA user_version=1").unwrap();
        drop(connection);

        let mut backend = SqliteWindowsLogBackend::open(database.path()).unwrap();
        let version: i64 = backend
            .connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, DB_SCHEMA_VERSION);
        let legacy_replay = backend
            .append(
                "owner-a",
                "app-a",
                "stdout",
                "legacy-request",
                b"legacy",
                session_limits(),
            )
            .unwrap();
        assert!(legacy_replay.replayed);
        assert_eq!(legacy_replay.sequence, 1);
        assert_eq!(backend.append_head("owner-a", "app-a", "stdout"), Ok(1));
        let new = backend
            .append_sequenced(
                "owner-a",
                "app-a",
                "stdout",
                "sequenced-request",
                1,
                b"new",
                session_limits(),
            )
            .unwrap();
        assert_eq!(new.sequence, 2);
        let legacy_count: u64 = backend
            .connection
            .query_row("SELECT count(*) FROM log_receipts", [], |row| row.get(0))
            .unwrap();
        assert_eq!(legacy_count, 1);
    }

    #[test]
    fn sqlite_log_provider_pins_database_path_until_drop() {
        let database = TestDatabase::new();
        let directory = database.path().parent().unwrap().to_path_buf();
        let moved = directory.with_extension("moved");
        let backend = SqliteWindowsLogBackend::open(database.path()).unwrap();
        assert!(database.path().is_file());
        assert!(fs::rename(&directory, &moved).is_err());
        drop(backend);
        fs::rename(&directory, &moved).unwrap();
        fs::rename(&moved, &directory).unwrap();
    }
}
