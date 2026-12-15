//! Optional SQLite implementation of the bounded OzmaFS item-store contract.
//!
//! The broker can select this provider for get/put, owner-scoped snapshot/feed
//! and index routes. Its optional process-local open-lease manager is a
//! separate trusted composition. WAL/FULL are not a power-loss claim.

#[cfg(test)]
use crate::ozmafs::LocalItemStore;
use crate::ozmafs::{
    canonical_entry_path, FeedEntry, FeedPage, ItemChange, ItemValue, ObserveBatch,
    ObserveLeaseRequest, OpenLeaseRequest, OpenLeaseToken, OpenMode, PutReceipt, ReceiptOutcome,
    SnapshotCursor, SnapshotEntry, SnapshotPage, StoreError,
};
use crate::ozmafs_index::{IndexCursor, IndexPage};
use ozmaos_broker_contracts::BrokerFault;
use ozmaos_core_runtime_services::FileEntryReadProvider;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Instant;

pub use crate::ozmafs::{
    FileEntry, FileEntryChange, FileEntryChangeKind, FileEntryFeedCursor, FileEntryFeedPage,
    FileEntrySnapshotCursor, FileEntrySnapshotPage,
};

const MAX_ITEM_BYTES: usize = 1024 * 1024;
const MAX_STORE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ITEMS: u64 = 2048;
const MAX_REVISIONS: u64 = 8192;
const MAX_RECEIPTS: u64 = 4096;
const MAX_INDEX_ENTRIES: u64 = 2048;
const MAX_INDEX_PAGE: usize = 128;
const MAX_SQLITE_OPEN_LEASES: usize = 1024;
const MAX_SQLITE_OPEN_TTL_MS: u64 = 5 * 60 * 1000;
const MAX_SQLITE_OBSERVE_RECEIPTS: usize = 4096;
const MAX_SQLITE_REVOKED_CALLERS: usize = 8192;
const MAX_FILE_ENTRIES_PER_OWNER: u64 = 16_384;
const MAX_FILE_ENTRIES_TOTAL: u64 = 16_384;
const MAX_FILE_ENTRY_CHANGES_PER_OWNER: u64 = 65_536;
const MAX_FILE_ENTRY_CHANGES_TOTAL: u64 = 65_536;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FileEntryTransactionStage {
    DestinationDeleted,
    EntryWritten,
    ChangeWritten,
    ReceiptWritten,
    Committed,
}

/// Common byte operations that can be implemented by local and SQL providers.
/// Authorization and owner derivation remain the responsibility of the broker.
pub trait ItemStoreProvider {
    fn provider_get(
        &mut self,
        owner: &str,
        item: &str,
        revision: Option<u64>,
    ) -> Result<ItemValue, StoreError>;

    fn provider_put(
        &mut self,
        owner: &str,
        item: &str,
        request_id: &str,
        expected_revision: u64,
        bytes: &[u8],
    ) -> Result<PutReceipt, StoreError>;

    fn provider_lookup_receipt(&mut self, owner: &str, request_id: &str) -> Option<PutReceipt>;
}

/// SQLite-backed bounded item store. A SQLite transaction atomically commits
/// immutable bytes, head movement and the original request receipt.
pub struct SqliteItemStore {
    connection: Connection,
    incarnation: String,
    logical_payload_limit: u64,
    file_entry_owner_limit: u64,
    file_entry_global_limit: u64,
    file_entry_change_owner_limit: u64,
    file_entry_change_global_limit: u64,
    // Keep the cross-process writer lease alive for this handle's lifetime.
    // SQLite still supplies transaction locking; this lease prevents two
    // daemon instances from both claiming the same provider configuration.
    _writer_lock: File,
}

#[derive(Debug, Clone)]
struct SqliteLeaseRecord {
    caller: String,
    owner: String,
    item: String,
    store_incarnation: String,
    mode: OpenMode,
    pinned_revision: u64,
    current_revision: u64,
    position: u64,
    deadline_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SqliteObserveReceipt {
    caller: String,
    owner: String,
    token: OpenLeaseToken,
    limit: usize,
    batch: ObserveBatch,
}

/// Bounded, process-local lease manager for the SQLite provider. Tokens bind
/// to both this manager and the specific opened database handle; reopening the
/// provider invalidates prior leases even if the manager is accidentally kept.
/// Caller and owner remain trusted-host inputs supplied by the broker.
pub struct SqliteOpenLeaseManager {
    incarnation: String,
    next_lease: u64,
    max_leases: usize,
    last_now_ms: Option<u64>,
    leases: BTreeMap<String, SqliteLeaseRecord>,
    expired_leases: BTreeSet<String>,
    revoked_callers: BTreeSet<String>,
    observe_receipts: BTreeMap<String, SqliteObserveReceipt>,
    clock_origin: Instant,
}

impl SqliteOpenLeaseManager {
    pub fn new(max_leases: usize) -> Result<Self, StoreError> {
        if max_leases == 0 || max_leases > MAX_SQLITE_OPEN_LEASES {
            return Err(StoreError::Invalid("open lease capacity"));
        }
        Ok(Self {
            incarnation: random_incarnation()?,
            next_lease: 1,
            max_leases,
            last_now_ms: None,
            leases: BTreeMap::new(),
            expired_leases: BTreeSet::new(),
            revoked_callers: BTreeSet::new(),
            observe_receipts: BTreeMap::new(),
            clock_origin: Instant::now(),
        })
    }

    pub fn now_ms(&self) -> u64 {
        self.clock_origin
            .elapsed()
            .as_millis()
            .min(u64::MAX as u128) as u64
    }

    pub fn active_lease_count(&self) -> usize {
        self.leases.len()
    }

    pub fn acquire(
        &mut self,
        store: &mut SqliteItemStore,
        request: OpenLeaseRequest<'_>,
    ) -> Result<(OpenLeaseToken, ItemValue), StoreError> {
        let OpenLeaseRequest {
            caller,
            owner,
            item,
            mode,
            now_ms,
            ttl_ms,
        } = request;
        self.advance_time(now_ms)?;
        self.expire_due(now_ms)?;
        validate_id(caller)?;
        validate_id(owner)?;
        validate_lease_ttl(ttl_ms)?;
        if self.revoked_callers.contains(caller) {
            return Err(StoreError::LeaseDenied);
        }
        if self.leases.len() >= self.max_leases {
            return Err(StoreError::LeaseTableFull);
        }
        let deadline_ms = now_ms
            .checked_add(ttl_ms)
            .ok_or(StoreError::Invalid("lease deadline overflow"))?;
        let value = store.get(owner, item, None)?;
        let position = store.watermark()?;
        let sequence = self.next_lease;
        self.next_lease = sequence.checked_add(1).ok_or(StoreError::CorruptState)?;
        let lease_id = format!("{}-lease-{sequence}", self.incarnation);
        let token = OpenLeaseToken {
            lease_id: lease_id.clone(),
            incarnation: self.incarnation.clone(),
        };
        self.leases.insert(
            lease_id,
            SqliteLeaseRecord {
                caller: caller.to_owned(),
                owner: owner.to_owned(),
                item: item.to_owned(),
                store_incarnation: store.incarnation.clone(),
                mode,
                pinned_revision: value.revision,
                current_revision: value.revision,
                position,
                deadline_ms,
            },
        );
        Ok((token, value))
    }

    pub fn renew(
        &mut self,
        store: &SqliteItemStore,
        token: &OpenLeaseToken,
        caller: &str,
        owner: &str,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<u64, StoreError> {
        self.advance_time(now_ms)?;
        self.expire_due(now_ms)?;
        validate_lease_ttl(ttl_ms)?;
        self.checked_lease(token, caller, owner, Some(store.incarnation()), now_ms)?;
        let deadline = now_ms
            .checked_add(ttl_ms)
            .ok_or(StoreError::Invalid("lease deadline overflow"))?;
        self.leases
            .get_mut(&token.lease_id)
            .ok_or(StoreError::HandleClosed)?
            .deadline_ms = deadline;
        Ok(deadline)
    }

    pub fn read(
        &mut self,
        store: &mut SqliteItemStore,
        token: &OpenLeaseToken,
        caller: &str,
        owner: &str,
        now_ms: u64,
    ) -> Result<ItemValue, StoreError> {
        self.advance_time(now_ms)?;
        self.expire_due(now_ms)?;
        let record = self
            .checked_lease(token, caller, owner, Some(store.incarnation()), now_ms)?
            .clone();
        let revision = match record.mode {
            OpenMode::Pinned => record.pinned_revision,
            OpenMode::Following => record.current_revision,
        };
        store.get(&record.owner, &record.item, Some(revision))
    }

    pub fn observe_with_receipt(
        &mut self,
        store: &mut SqliteItemStore,
        token: &OpenLeaseToken,
        request: ObserveLeaseRequest<'_>,
    ) -> Result<ObserveBatch, StoreError> {
        let ObserveLeaseRequest {
            caller,
            owner,
            now_ms,
            request_id,
            limit,
        } = request;
        self.advance_time(now_ms)?;
        self.expire_due(now_ms)?;
        validate_id(request_id)?;
        self.checked_lease(token, caller, owner, Some(store.incarnation()), now_ms)?;
        self.prune_observe_receipts();
        if let Some(receipt) = self.observe_receipts.get(request_id) {
            if receipt.caller != caller
                || receipt.owner != owner
                || receipt.token != *token
                || receipt.limit != limit
            {
                return Err(StoreError::RequestIdConflict);
            }
            return Ok(receipt.batch.clone());
        }
        if self.observe_receipts.len() >= MAX_SQLITE_OBSERVE_RECEIPTS {
            return Err(StoreError::LeaseTableFull);
        }
        let batch = self.observe(store, token, caller, owner, now_ms, limit)?;
        self.observe_receipts.insert(
            request_id.to_owned(),
            SqliteObserveReceipt {
                caller: caller.to_owned(),
                owner: owner.to_owned(),
                token: token.clone(),
                limit,
                batch: batch.clone(),
            },
        );
        Ok(batch)
    }

    pub fn observe(
        &mut self,
        store: &mut SqliteItemStore,
        token: &OpenLeaseToken,
        caller: &str,
        owner: &str,
        now_ms: u64,
        limit: usize,
    ) -> Result<ObserveBatch, StoreError> {
        self.advance_time(now_ms)?;
        self.expire_due(now_ms)?;
        if limit == 0 || limit > 128 {
            return Err(StoreError::Invalid("observation batch limit"));
        }
        let record = self
            .checked_lease(token, caller, owner, Some(store.incarnation()), now_ms)?
            .clone();
        let watermark = store.watermark()?;
        if record.position > watermark {
            return Err(StoreError::InvalidPosition);
        }
        let mut changes =
            store.changes_after(&record.owner, &record.item, record.position, limit + 1)?;
        let has_more = changes.len() > limit;
        changes.truncate(limit);
        let next_position = if has_more {
            changes
                .last()
                .map(|change| change.revision)
                .unwrap_or(record.position)
        } else {
            watermark
        };
        let live = self
            .leases
            .get_mut(&token.lease_id)
            .ok_or(StoreError::HandleClosed)?;
        live.position = next_position;
        if live.mode == OpenMode::Following {
            if let Some(change) = changes.last() {
                live.current_revision = change.revision;
            }
        }
        Ok(ObserveBatch {
            changes,
            position: next_position,
            has_more,
        })
    }

    pub fn release(
        &mut self,
        store: &SqliteItemStore,
        token: &OpenLeaseToken,
        caller: &str,
        owner: &str,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        self.advance_time(now_ms)?;
        self.expire_due(now_ms)?;
        self.checked_lease(token, caller, owner, Some(store.incarnation()), now_ms)?;
        self.leases.remove(&token.lease_id);
        self.remove_receipts_for_token(token);
        Ok(())
    }

    /// Revoke every handle for one authenticated app instance and prevent
    /// further acquisitions for that caller in this manager incarnation.
    pub fn revoke_session(&mut self, caller: &str, now_ms: u64) -> Result<usize, StoreError> {
        self.advance_time(now_ms)?;
        self.expire_due(now_ms)?;
        validate_id(caller)?;
        if !self.revoked_callers.contains(caller)
            && self.revoked_callers.len() >= MAX_SQLITE_REVOKED_CALLERS
        {
            return Err(StoreError::LeaseTableFull);
        }
        let ids = self
            .leases
            .iter()
            .filter(|(_, record)| record.caller == caller)
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        for id in &ids {
            self.leases.remove(id);
            self.remove_receipts_for_id(id);
        }
        self.revoked_callers.insert(caller.to_owned());
        Ok(ids.len())
    }

    pub fn reap_expired(&mut self, now_ms: u64) -> Result<usize, StoreError> {
        self.advance_time(now_ms)?;
        self.expire_due(now_ms)
    }

    fn checked_lease(
        &self,
        token: &OpenLeaseToken,
        caller: &str,
        owner: &str,
        store_incarnation: Option<&str>,
        now_ms: u64,
    ) -> Result<&SqliteLeaseRecord, StoreError> {
        if token.incarnation != self.incarnation {
            return Err(StoreError::IncarnationMismatch);
        }
        let record = self.leases.get(&token.lease_id).ok_or_else(|| {
            if self.expired_leases.contains(&token.lease_id) {
                StoreError::LeaseExpired
            } else {
                StoreError::HandleClosed
            }
        })?;
        if record.deadline_ms <= now_ms {
            return Err(StoreError::LeaseExpired);
        }
        if record.caller != caller || record.owner != owner {
            return Err(StoreError::LeaseDenied);
        }
        if store_incarnation.is_some_and(|incarnation| incarnation != record.store_incarnation) {
            return Err(StoreError::IncarnationMismatch);
        }
        Ok(record)
    }

    fn advance_time(&mut self, now_ms: u64) -> Result<(), StoreError> {
        if self.last_now_ms.is_some_and(|last| now_ms < last) {
            return Err(StoreError::ClockRegression);
        }
        self.last_now_ms = Some(now_ms);
        Ok(())
    }

    fn expire_due(&mut self, now_ms: u64) -> Result<usize, StoreError> {
        let expired = self
            .leases
            .iter()
            .filter(|(_, record)| record.deadline_ms <= now_ms)
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        for id in &expired {
            self.leases.remove(id);
            self.remove_receipts_for_id(id);
            self.expired_leases.insert(id.clone());
        }
        while self.expired_leases.len() > MAX_SQLITE_OPEN_LEASES {
            if let Some(oldest) = self.expired_leases.iter().next().cloned() {
                self.expired_leases.remove(&oldest);
            }
        }
        Ok(expired.len())
    }

    fn prune_observe_receipts(&mut self) {
        let active_ids: BTreeSet<&str> = self.leases.keys().map(String::as_str).collect();
        self.observe_receipts
            .retain(|_, receipt| active_ids.contains(receipt.token.lease_id.as_str()));
    }

    fn remove_receipts_for_token(&mut self, token: &OpenLeaseToken) {
        self.remove_receipts_for_id(&token.lease_id);
    }

    fn remove_receipts_for_id(&mut self, lease_id: &str) {
        self.observe_receipts
            .retain(|_, receipt| receipt.token.lease_id != lease_id);
    }
}

impl SqliteItemStore {
    #[cfg(test)]
    pub(crate) fn seed_receipt_capacity_fixture(&mut self, owner: &str, prefix: &str, count: u64) {
        let transaction = self.connection.transaction().unwrap();
        for index in 0..count {
            transaction.execute(
                "INSERT INTO receipts(owner,request_id,item,expected_revision,digest,payload_bytes,result_revision,current_revision) VALUES(?1,?2,'fixture',0,?3,0,NULL,0)",
                params![owner, format!("{prefix}{index}"), "0".repeat(64)],
            ).unwrap();
        }
        transaction.commit().unwrap();
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = prepare_private_database_path(path.as_ref())?;
        let writer_lock = acquire_sqlite_writer_lock(&path)?;
        let incarnation = random_incarnation()?;
        let connection = Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(sql_error)?;
        connection
            .busy_timeout(std::time::Duration::from_secs(2))
            .map_err(sql_error)?;
        connection
            .execute_batch(
                "PRAGMA foreign_keys=ON;
             PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS revisions (
               revision INTEGER PRIMARY KEY AUTOINCREMENT,
               owner TEXT NOT NULL,
               item TEXT NOT NULL,
               digest TEXT NOT NULL,
               payload BLOB NOT NULL,
               UNIQUE(owner,item,revision)
             );
             CREATE TABLE IF NOT EXISTS heads (
               owner TEXT NOT NULL,
               item TEXT NOT NULL,
               revision INTEGER NOT NULL,
               PRIMARY KEY(owner,item),
               FOREIGN KEY(owner,item,revision) REFERENCES revisions(owner,item,revision)
             );
             CREATE TABLE IF NOT EXISTS receipts (
               owner TEXT NOT NULL,
               request_id TEXT NOT NULL,
               item TEXT NOT NULL,
               expected_revision INTEGER NOT NULL,
               digest TEXT NOT NULL,
               payload_bytes INTEGER NOT NULL,
               result_revision INTEGER,
               current_revision INTEGER,
               outcome TEXT NOT NULL DEFAULT 'conflict',
               PRIMARY KEY(owner,request_id)
             );
             CREATE TABLE IF NOT EXISTS file_entries (
               entry_id INTEGER PRIMARY KEY AUTOINCREMENT,
               owner TEXT NOT NULL,
               path TEXT NOT NULL,
               item TEXT NOT NULL,
               UNIQUE(owner,path),
               UNIQUE(owner,entry_id),
               FOREIGN KEY(owner,item) REFERENCES heads(owner,item)
             );
             CREATE TABLE IF NOT EXISTS file_entry_changes (
               owner TEXT NOT NULL,
               sequence INTEGER NOT NULL,
               kind TEXT NOT NULL,
               entry_id INTEGER NOT NULL,
               old_path TEXT,
               path TEXT NOT NULL,
               item TEXT NOT NULL,
               item_revision INTEGER NOT NULL,
               replaced_entry_id INTEGER,
               PRIMARY KEY(owner,sequence),
               FOREIGN KEY(owner,item,item_revision) REFERENCES revisions(owner,item,revision)
             );
             CREATE TABLE IF NOT EXISTS file_entry_receipts (
               owner TEXT NOT NULL,
               request_id TEXT NOT NULL,
               fingerprint TEXT NOT NULL,
               response_json TEXT NOT NULL,
               PRIMARY KEY(owner,request_id)
             );",
            )
            .map_err(sql_error)?;
        let mut receipt_columns = BTreeSet::new();
        {
            let mut statement = connection
                .prepare("PRAGMA table_info(receipts)")
                .map_err(sql_error)?;
            let rows = statement
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(sql_error)?;
            for row in rows {
                receipt_columns.insert(row.map_err(sql_error)?);
            }
        }
        if !receipt_columns.contains("outcome") {
            connection
                .execute_batch(
                    "ALTER TABLE receipts ADD COLUMN outcome TEXT NOT NULL DEFAULT 'conflict';\
                 UPDATE receipts SET outcome='committed' WHERE result_revision IS NOT NULL;",
                )
                .map_err(sql_error)?;
        }
        validate_sqlite_sidecars(&path)?;
        Ok(Self {
            connection,
            incarnation,
            logical_payload_limit: MAX_STORE_BYTES,
            file_entry_owner_limit: MAX_FILE_ENTRIES_PER_OWNER,
            file_entry_global_limit: MAX_FILE_ENTRIES_TOTAL,
            file_entry_change_owner_limit: MAX_FILE_ENTRY_CHANGES_PER_OWNER,
            file_entry_change_global_limit: MAX_FILE_ENTRY_CHANGES_TOTAL,
            _writer_lock: writer_lock,
        })
    }

    pub fn incarnation(&self) -> &str {
        &self.incarnation
    }

    #[cfg(test)]
    pub(crate) fn set_logical_payload_limit_for_test(&mut self, limit: u64) {
        self.logical_payload_limit = limit;
    }

    pub fn get(
        &mut self,
        owner: &str,
        item: &str,
        revision: Option<u64>,
    ) -> Result<ItemValue, StoreError> {
        validate_id(owner)?;
        validate_id(item)?;
        let selected = match revision {
            Some(revision) => revision,
            None => self
                .connection
                .query_row(
                    "SELECT revision FROM heads WHERE owner=?1 AND item=?2",
                    params![owner, item],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql_error)?
                .ok_or(StoreError::NotFound)?,
        };
        let (digest, bytes): (String, Vec<u8>) = self
            .connection
            .query_row(
                "SELECT digest,payload FROM revisions WHERE owner=?1 AND item=?2 AND revision=?3",
                params![owner, item, selected],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(sql_error)?
            .ok_or(StoreError::NotFound)?;
        if format!("{:x}", Sha256::digest(&bytes)) != digest || bytes.len() > MAX_ITEM_BYTES {
            return Err(StoreError::CorruptState);
        }
        Ok(ItemValue {
            revision: selected,
            digest,
            bytes,
        })
    }

    pub fn put(
        &mut self,
        owner: &str,
        item: &str,
        request_id: &str,
        expected_revision: u64,
        bytes: &[u8],
    ) -> Result<PutReceipt, StoreError> {
        self.put_with_logical_limit(
            owner,
            item,
            request_id,
            expected_revision,
            bytes,
            self.logical_payload_limit,
        )
    }

    fn put_with_logical_limit(
        &mut self,
        owner: &str,
        item: &str,
        request_id: &str,
        expected_revision: u64,
        bytes: &[u8],
        logical_limit: u64,
    ) -> Result<PutReceipt, StoreError> {
        validate_id(owner)?;
        validate_id(item)?;
        validate_id(request_id)?;
        if bytes.len() > MAX_ITEM_BYTES {
            return Err(StoreError::Invalid("item bytes exceed limit"));
        }
        let digest = format!("{:x}", Sha256::digest(bytes));
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_error)?;
        if let Some((old_item, old_expected, old_digest, old_bytes, result, conflict, outcome)) = transaction
            .query_row(
                "SELECT item,expected_revision,digest,payload_bytes,result_revision,current_revision,outcome \
                 FROM receipts WHERE owner=?1 AND request_id=?2",
                params![owner, request_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, u64>(1)?,
                    row.get::<_, String>(2)?, row.get::<_, u64>(3)?,
                    row.get::<_, Option<u64>>(4)?, row.get::<_, Option<u64>>(5)?, row.get::<_, String>(6)?)),
            )
            .optional()
            .map_err(sql_error)?
        {
            if (old_item.as_str(), old_expected, old_digest.as_str(), old_bytes)
                != (item, expected_revision, digest.as_str(), bytes.len() as u64)
            {
                return Err(StoreError::RequestIdConflict);
            }
            transaction.commit().map_err(sql_error)?;
            return match outcome.as_str() {
                "quota_exceeded" => Err(StoreError::QuotaExceeded),
                "conflict" => operation_result(request_id, result, conflict),
                "committed" => operation_result(request_id, result, conflict),
                _ => Err(StoreError::CorruptState),
            };
        }

        let receipt_count: u64 = transaction
            .query_row("SELECT count(*) FROM receipts", [], |row| row.get(0))
            .map_err(sql_error)?;
        if receipt_count >= MAX_RECEIPTS {
            return Err(StoreError::QuotaExceeded);
        }

        let current: u64 = transaction
            .query_row(
                "SELECT revision FROM heads WHERE owner=?1 AND item=?2",
                params![owner, item],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_error)?
            .unwrap_or(0);
        if current != expected_revision {
            transaction
                .execute(
                    "INSERT INTO receipts(owner,request_id,item,expected_revision,digest,payload_bytes,current_revision,outcome) \
                     VALUES(?1,?2,?3,?4,?5,?6,?7,'conflict')",
                    params![owner, request_id, item, expected_revision, digest, bytes.len() as u64, current],
                )
                .map_err(sql_error)?;
            transaction.commit().map_err(sql_error)?;
            return Err(StoreError::Conflict {
                current_revision: current,
            });
        }

        let item_count: u64 = transaction
            .query_row("SELECT count(*) FROM heads", [], |row| row.get(0))
            .map_err(sql_error)?;
        let revision_count: u64 = transaction
            .query_row("SELECT count(*) FROM revisions", [], |row| row.get(0))
            .map_err(sql_error)?;
        let stored_bytes: u64 = transaction
            .query_row(
                "SELECT coalesce((SELECT sum(length(payload)) FROM revisions),0) + coalesce((SELECT sum(payload_bytes) FROM receipts),0)",
                [],
                |row| row.get(0),
            )
            .map_err(sql_error)?;
        let exists: bool = transaction
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM heads WHERE owner=?1 AND item=?2)",
                params![owner, item],
                |row| row.get(0),
            )
            .map_err(sql_error)?;
        if revision_count >= MAX_REVISIONS
            || (!exists && item_count >= MAX_ITEMS)
            || stored_bytes.saturating_add((bytes.len() as u64).saturating_mul(2)) > logical_limit
        {
            transaction.execute(
                "INSERT INTO receipts(owner,request_id,item,expected_revision,digest,payload_bytes,current_revision,outcome) \
                 VALUES(?1,?2,?3,?4,?5,?6,?7,'quota_exceeded')",
                params![owner, request_id, item, expected_revision, digest, bytes.len() as u64, current],
            ).map_err(sql_error)?;
            transaction.commit().map_err(sql_error)?;
            return Err(StoreError::QuotaExceeded);
        }
        transaction
            .execute(
                "INSERT INTO revisions(owner,item,digest,payload) VALUES(?1,?2,?3,?4)",
                params![owner, item, digest, bytes],
            )
            .map_err(sql_error)?;
        let revision = transaction.last_insert_rowid() as u64;
        transaction
            .execute(
                "INSERT INTO heads(owner,item,revision) VALUES(?1,?2,?3) \
                 ON CONFLICT(owner,item) DO UPDATE SET revision=excluded.revision",
                params![owner, item, revision],
            )
            .map_err(sql_error)?;
        transaction
            .execute(
                "INSERT INTO receipts(owner,request_id,item,expected_revision,digest,payload_bytes,result_revision,outcome) \
                 VALUES(?1,?2,?3,?4,?5,?6,?7,'committed')",
                params![owner, request_id, item, expected_revision, digest, bytes.len() as u64, revision],
            )
            .map_err(sql_error)?;
        transaction.commit().map_err(sql_error)?;
        receipt(request_id, Some(revision), None)
    }

    pub fn lookup_receipt(&mut self, owner: &str, request_id: &str) -> Option<PutReceipt> {
        let row = self.connection.query_row(
            "SELECT result_revision,current_revision,outcome FROM receipts WHERE owner=?1 AND request_id=?2",
            params![owner, request_id],
            |row| Ok((row.get::<_, Option<u64>>(0)?, row.get::<_, Option<u64>>(1)?, row.get::<_, String>(2)?)),
        ).optional().ok().flatten()?;
        match row.2.as_str() {
            "quota_exceeded" => Some(PutReceipt {
                request_id: request_id.to_owned(),
                revision: None,
                outcome: ReceiptOutcome::QuotaExceeded,
            }),
            "committed" | "conflict" => receipt(request_id, row.0, row.1).ok(),
            _ => None,
        }
    }

    /// Return one stable owner-scoped view of item heads. The sequence counts
    /// only that owner's committed revisions; later writes do not change pages
    /// anchored to an earlier sequence.
    pub fn snapshot(
        &self,
        owner: &str,
        cursor: Option<&SnapshotCursor>,
        limit: usize,
    ) -> Result<SnapshotPage, StoreError> {
        validate_id(owner)?;
        validate_view_limit(limit)?;
        let sequence: u64 = self
            .connection
            .query_row(
                "SELECT count(*) FROM revisions WHERE owner=?1",
                params![owner],
                |row| row.get(0),
            )
            .map_err(sql_error)?;
        let snapshot_sequence = cursor.map_or(sequence, |cursor| cursor.sequence);
        if snapshot_sequence > sequence {
            return Err(StoreError::Invalid(
                "snapshot cursor sequence is ahead of the owner feed",
            ));
        }
        if let Some(cursor) = cursor {
            if cursor.owner != owner {
                return Err(StoreError::Invalid(
                    "snapshot cursor belongs to another owner",
                ));
            }
            validate_id(&cursor.after_item)?;
        }
        let cutoff: u64 = if snapshot_sequence == 0 {
            0
        } else {
            self.connection
                .query_row(
                    "SELECT revision FROM revisions WHERE owner=?1 ORDER BY revision LIMIT 1 OFFSET ?2",
                    params![owner, snapshot_sequence - 1],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql_error)?
                .ok_or(StoreError::CorruptState)?
        };
        if let Some(cursor) = cursor {
            let anchored: bool = self
                .connection
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM revisions WHERE owner=?1 AND item=?2 AND revision<=?3)",
                    params![owner, cursor.after_item, cutoff],
                    |row| row.get(0),
                )
                .map_err(sql_error)?;
            if !anchored {
                return Err(StoreError::Invalid(
                    "snapshot cursor item is not in this snapshot",
                ));
            }
        }

        let mut statement = self.connection.prepare(
            "SELECT r.item,r.revision,r.digest,length(r.payload) \
             FROM revisions r \
             WHERE r.owner=?1 AND r.revision<=?2 \
               AND r.revision=(SELECT max(latest.revision) FROM revisions latest \
                               WHERE latest.owner=r.owner AND latest.item=r.item AND latest.revision<=?2) \
               AND (?3 IS NULL OR r.item>?3) \
             ORDER BY r.item LIMIT ?4",
        ).map_err(sql_error)?;
        let mut rows = statement
            .query(params![
                owner,
                cutoff,
                cursor.map(|cursor| cursor.after_item.as_str()),
                limit + 1
            ])
            .map_err(sql_error)?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next().map_err(sql_error)? {
            entries.push(SnapshotEntry {
                item: row.get(0).map_err(sql_error)?,
                revision: row.get(1).map_err(sql_error)?,
                digest: row.get(2).map_err(sql_error)?,
                bytes: row.get(3).map_err(sql_error)?,
            });
        }
        let has_more = entries.len() > limit;
        entries.truncate(limit);
        let next = if has_more {
            entries.last().map(|last| SnapshotCursor {
                owner: owner.to_owned(),
                sequence: snapshot_sequence,
                after_item: last.item.clone(),
            })
        } else {
            None
        };
        Ok(SnapshotPage {
            sequence: snapshot_sequence,
            entries,
            next,
        })
    }

    /// Read a bounded page of committed changes after an owner-local sequence.
    /// Global revision gaps from other owners are not exposed by the sequence.
    pub fn committed_feed(
        &self,
        owner: &str,
        after_sequence: u64,
        limit: usize,
    ) -> Result<FeedPage, StoreError> {
        validate_id(owner)?;
        validate_view_limit(limit)?;
        let count: u64 = self
            .connection
            .query_row(
                "SELECT count(*) FROM revisions WHERE owner=?1",
                params![owner],
                |row| row.get(0),
            )
            .map_err(sql_error)?;
        if after_sequence > count {
            return Err(StoreError::Invalid(
                "feed cursor is ahead of the owner feed",
            ));
        }
        let mut statement = self
            .connection
            .prepare(
                "SELECT item,revision,digest,length(payload) FROM revisions \
             WHERE owner=?1 ORDER BY revision LIMIT ?2 OFFSET ?3",
            )
            .map_err(sql_error)?;
        let mut rows = statement
            .query(params![owner, limit, after_sequence])
            .map_err(sql_error)?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next().map_err(sql_error)? {
            entries.push(FeedEntry {
                sequence: after_sequence + entries.len() as u64 + 1,
                item: row.get(0).map_err(sql_error)?,
                revision: row.get(1).map_err(sql_error)?,
                digest: row.get(2).map_err(sql_error)?,
                bytes: row.get(3).map_err(sql_error)?,
            });
        }
        let next_sequence = after_sequence + entries.len() as u64;
        Ok(FeedPage {
            entries,
            next_sequence,
            has_more: next_sequence < count,
        })
    }

    /// Create a logical path entry for an existing item. Replacing an occupied
    /// path removes that entry identity and allocates a new one for this item.
    /// Item payload bytes remain exclusively in the revision table.
    pub fn create_file_entry(
        &mut self,
        owner: &str,
        path: &str,
        item: &str,
        replace: bool,
    ) -> Result<FileEntry, StoreError> {
        self.create_file_entry_inner(owner, path, item, replace, None)
    }

    pub fn create_file_entry_with_request(
        &mut self,
        owner: &str,
        request_id: &str,
        path: &str,
        item: &str,
        replace: bool,
    ) -> Result<FileEntry, StoreError> {
        self.create_file_entry_inner(owner, path, item, replace, Some(request_id))
    }

    fn create_file_entry_inner(
        &mut self,
        owner: &str,
        path: &str,
        item: &str,
        replace: bool,
        request_id: Option<&str>,
    ) -> Result<FileEntry, StoreError> {
        validate_id(owner)?;
        validate_id(item)?;
        let path = canonical_entry_path(path)?;
        let request_fingerprint = if let Some(request_id) = request_id {
            validate_id(request_id)?;
            Some((
                request_id,
                sqlite_file_entry_fingerprint("create", owner, &[path, item], replace),
            ))
        } else {
            None
        };
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_error)?;
        if let Some((request_id, fingerprint)) = &request_fingerprint {
            if let Some(response) =
                find_file_entry_receipt(&transaction, owner, request_id, fingerprint)?
            {
                transaction.commit().map_err(sql_error)?;
                return Ok(response);
            }
            ensure_file_entry_receipt_capacity(&transaction)?;
        }
        let item_revision: u64 = transaction
            .query_row(
                "SELECT revision FROM heads WHERE owner=?1 AND item=?2",
                params![owner, item],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_error)?
            .ok_or(StoreError::NotFound)?;
        let existing: Option<(u64, u64)> = transaction
            .query_row(
                "SELECT e.entry_id,h.revision FROM file_entries e \
                 JOIN heads h ON h.owner=e.owner AND h.item=e.item \
                 WHERE e.owner=?1 AND e.path=?2",
                params![owner, path],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(sql_error)?;
        if existing.is_some() && !replace {
            return Err(StoreError::EntryPathExists);
        }
        if existing.is_none() {
            let count: u64 = transaction
                .query_row(
                    "SELECT count(*) FROM file_entries WHERE owner=?1",
                    params![owner],
                    |row| row.get(0),
                )
                .map_err(sql_error)?;
            let total: u64 = transaction
                .query_row("SELECT count(*) FROM file_entries", [], |row| row.get(0))
                .map_err(sql_error)?;
            if count >= self.file_entry_owner_limit || total >= self.file_entry_global_limit {
                return Err(StoreError::QuotaExceeded);
            }
        }
        let replaced_entry_id = existing.map(|(id, _)| id);
        if let Some(replaced) = replaced_entry_id {
            transaction
                .execute(
                    "DELETE FROM file_entries WHERE owner=?1 AND entry_id=?2",
                    params![owner, replaced],
                )
                .map_err(sql_error)?;
            maybe_crash_file_entry_transaction(FileEntryTransactionStage::DestinationDeleted);
        }
        transaction
            .execute(
                "INSERT INTO file_entries(owner,path,item) VALUES(?1,?2,?3)",
                params![owner, path, item],
            )
            .map_err(sql_error)?;
        maybe_crash_file_entry_transaction(FileEntryTransactionStage::EntryWritten);
        let entry_id = transaction.last_insert_rowid() as u64;
        let kind = if replaced_entry_id.is_some() {
            FileEntryChangeKind::Replaced
        } else {
            FileEntryChangeKind::Created
        };
        append_file_entry_change(
            &transaction,
            owner,
            self.file_entry_change_owner_limit,
            self.file_entry_change_global_limit,
            EntryChangeDraft {
                kind,
                entry_id,
                old_path: None,
                path,
                item,
                item_revision,
                replaced_entry_id,
            },
        )?;
        maybe_crash_file_entry_transaction(FileEntryTransactionStage::ChangeWritten);
        let response = FileEntry {
            entry_id,
            path: path.to_owned(),
            item: item.to_owned(),
            item_revision,
        };
        if let Some((request_id, fingerprint)) = &request_fingerprint {
            insert_file_entry_receipt(&transaction, owner, request_id, fingerprint, &response)?;
            maybe_crash_file_entry_transaction(FileEntryTransactionStage::ReceiptWritten);
        }
        transaction.commit().map_err(sql_error)?;
        maybe_crash_file_entry_transaction(FileEntryTransactionStage::Committed);
        Ok(response)
    }

    /// Move or rename one logical path. The source identity survives the move;
    /// when `replace` is true, any destination identity is removed atomically.
    pub fn move_file_entry(
        &mut self,
        owner: &str,
        from: &str,
        to: &str,
        replace: bool,
    ) -> Result<FileEntry, StoreError> {
        self.move_file_entry_inner(owner, from, to, replace, None)
    }

    pub fn move_file_entry_with_request(
        &mut self,
        owner: &str,
        request_id: &str,
        from: &str,
        to: &str,
        replace: bool,
    ) -> Result<FileEntry, StoreError> {
        self.move_file_entry_inner(owner, from, to, replace, Some(request_id))
    }

    fn move_file_entry_inner(
        &mut self,
        owner: &str,
        from: &str,
        to: &str,
        replace: bool,
        request_id: Option<&str>,
    ) -> Result<FileEntry, StoreError> {
        validate_id(owner)?;
        let from = canonical_entry_path(from)?;
        let to = canonical_entry_path(to)?;
        let request_fingerprint = if let Some(request_id) = request_id {
            validate_id(request_id)?;
            Some((
                request_id,
                sqlite_file_entry_fingerprint("move", owner, &[from, to], replace),
            ))
        } else {
            None
        };
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_error)?;
        if let Some((request_id, fingerprint)) = &request_fingerprint {
            if let Some(response) =
                find_file_entry_receipt(&transaction, owner, request_id, fingerprint)?
            {
                transaction.commit().map_err(sql_error)?;
                return Ok(response);
            }
            ensure_file_entry_receipt_capacity(&transaction)?;
        }
        let source: Option<(u64, String, u64)> = transaction
            .query_row(
                "SELECT e.entry_id,e.item,h.revision FROM file_entries e \
                 JOIN heads h ON h.owner=e.owner AND h.item=e.item \
                 WHERE e.owner=?1 AND e.path=?2",
                params![owner, from],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(sql_error)?;
        let (entry_id, item, item_revision) = source.ok_or(StoreError::EntryNotFound)?;
        if from == to {
            let response = FileEntry {
                entry_id,
                path: from.to_owned(),
                item,
                item_revision,
            };
            if let Some((request_id, fingerprint)) = &request_fingerprint {
                insert_file_entry_receipt(&transaction, owner, request_id, fingerprint, &response)?;
                maybe_crash_file_entry_transaction(FileEntryTransactionStage::ReceiptWritten);
            }
            transaction.commit().map_err(sql_error)?;
            maybe_crash_file_entry_transaction(FileEntryTransactionStage::Committed);
            return Ok(response);
        }
        let destination: Option<u64> = transaction
            .query_row(
                "SELECT entry_id FROM file_entries WHERE owner=?1 AND path=?2",
                params![owner, to],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_error)?;
        if destination.is_some() && !replace {
            return Err(StoreError::EntryPathExists);
        }
        if let Some(displaced) = destination {
            transaction
                .execute(
                    "DELETE FROM file_entries WHERE owner=?1 AND entry_id=?2",
                    params![owner, displaced],
                )
                .map_err(sql_error)?;
            maybe_crash_file_entry_transaction(FileEntryTransactionStage::DestinationDeleted);
        }
        transaction
            .execute(
                "UPDATE file_entries SET path=?3 WHERE owner=?1 AND entry_id=?2",
                params![owner, entry_id, to],
            )
            .map_err(sql_error)?;
        maybe_crash_file_entry_transaction(FileEntryTransactionStage::EntryWritten);
        append_file_entry_change(
            &transaction,
            owner,
            self.file_entry_change_owner_limit,
            self.file_entry_change_global_limit,
            EntryChangeDraft {
                kind: if destination.is_some() {
                    FileEntryChangeKind::Replaced
                } else {
                    FileEntryChangeKind::Moved
                },
                entry_id,
                old_path: Some(from),
                path: to,
                item: &item,
                item_revision,
                replaced_entry_id: destination,
            },
        )?;
        maybe_crash_file_entry_transaction(FileEntryTransactionStage::ChangeWritten);
        let response = FileEntry {
            entry_id,
            path: to.to_owned(),
            item,
            item_revision,
        };
        if let Some((request_id, fingerprint)) = &request_fingerprint {
            insert_file_entry_receipt(&transaction, owner, request_id, fingerprint, &response)?;
            maybe_crash_file_entry_transaction(FileEntryTransactionStage::ReceiptWritten);
        }
        transaction.commit().map_err(sql_error)?;
        maybe_crash_file_entry_transaction(FileEntryTransactionStage::Committed);
        Ok(response)
    }

    /// Resolve a canonical logical path within one owner and return the
    /// referenced item's current head revision. This never opens a host path.
    pub fn lookup_file_entry(&self, owner: &str, path: &str) -> Result<FileEntry, StoreError> {
        validate_id(owner)?;
        let path = canonical_entry_path(path)?;
        self.connection
            .query_row(
                "SELECT e.entry_id,e.path,e.item,h.revision FROM file_entries e \
                 JOIN heads h ON h.owner=e.owner AND h.item=e.item \
                 WHERE e.owner=?1 AND e.path=?2",
                params![owner, path],
                |row| {
                    Ok(FileEntry {
                        entry_id: row.get(0)?,
                        path: row.get(1)?,
                        item: row.get(2)?,
                        item_revision: row.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(sql_error)?
            .ok_or(StoreError::EntryNotFound)
    }

    /// Read a bounded owner-local entry-change page. Cursors bind the owner and
    /// current watermark; any later entry mutation makes the cursor stale.
    pub fn file_entry_feed(
        &self,
        owner: &str,
        cursor: Option<&FileEntryFeedCursor>,
        limit: usize,
    ) -> Result<FileEntryFeedPage, StoreError> {
        validate_id(owner)?;
        validate_view_limit(limit)?;
        let watermark: u64 = self
            .connection
            .query_row(
                "SELECT COALESCE(MAX(sequence),0) FROM file_entry_changes WHERE owner=?1",
                params![owner],
                |row| row.get(0),
            )
            .map_err(sql_error)?;
        let after = if let Some(cursor) = cursor {
            if cursor.owner != owner || cursor.watermark != watermark {
                return Err(StoreError::InvalidPosition);
            }
            if cursor.after_sequence > watermark {
                return Err(StoreError::InvalidPosition);
            }
            cursor.after_sequence
        } else {
            0
        };
        let mut statement = self
            .connection
            .prepare(
                "SELECT sequence,kind,entry_id,old_path,path,item,item_revision,replaced_entry_id \
                 FROM file_entry_changes WHERE owner=?1 AND sequence>?2 AND sequence<=?3 \
                 ORDER BY sequence LIMIT ?4",
            )
            .map_err(sql_error)?;
        let mut rows = statement
            .query(params![owner, after, watermark, limit + 1])
            .map_err(sql_error)?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next().map_err(sql_error)? {
            entries.push(FileEntryChange {
                sequence: row.get(0).map_err(sql_error)?,
                kind: parse_entry_change_kind(&row.get::<_, String>(1).map_err(sql_error)?)?,
                entry_id: row.get(2).map_err(sql_error)?,
                old_path: row.get(3).map_err(sql_error)?,
                path: row.get(4).map_err(sql_error)?,
                item: row.get(5).map_err(sql_error)?,
                item_revision: row.get(6).map_err(sql_error)?,
                replaced_entry_id: row.get(7).map_err(sql_error)?,
            });
        }
        let has_more = entries.len() > limit;
        entries.truncate(limit);
        let next = if has_more {
            entries.last().map(|entry| FileEntryFeedCursor {
                owner: owner.to_owned(),
                watermark,
                after_sequence: entry.sequence,
            })
        } else {
            None
        };
        Ok(FileEntryFeedPage {
            watermark,
            entries,
            next,
        })
    }

    /// Page the current owner-scoped path-to-item graph. The cursor binds both
    /// owner-local path changes and item revisions in one SQLite read snapshot.
    pub fn file_entry_snapshot(
        &mut self,
        owner: &str,
        cursor: Option<&FileEntrySnapshotCursor>,
        limit: usize,
    ) -> Result<FileEntrySnapshotPage, StoreError> {
        validate_id(owner)?;
        validate_view_limit(limit)?;
        let transaction = self.connection.transaction().map_err(sql_error)?;
        let entry_sequence: u64 = transaction
            .query_row(
                "SELECT COALESCE(MAX(sequence),0) FROM file_entry_changes WHERE owner=?1",
                params![owner],
                |row| row.get(0),
            )
            .map_err(sql_error)?;
        let content_sequence: u64 = transaction
            .query_row(
                "SELECT count(*) FROM revisions WHERE owner=?1",
                params![owner],
                |row| row.get(0),
            )
            .map_err(sql_error)?;
        let after_path = if let Some(cursor) = cursor {
            if cursor.owner != owner
                || cursor.entry_sequence != entry_sequence
                || cursor.content_sequence != content_sequence
                || canonical_entry_path(&cursor.after_path).ok() != Some(cursor.after_path.as_str())
            {
                return Err(StoreError::InvalidPosition);
            }
            Some(cursor.after_path.as_str())
        } else {
            None
        };
        let mut statement = transaction
            .prepare(
                "SELECT e.entry_id,e.path,e.item,h.revision \
                 FROM file_entries e JOIN heads h ON h.owner=e.owner AND h.item=e.item \
                 WHERE e.owner=?1 AND (?2 IS NULL OR e.path>?2) \
                 ORDER BY e.path LIMIT ?3",
            )
            .map_err(sql_error)?;
        let mut rows = statement
            .query(params![owner, after_path, limit + 1])
            .map_err(sql_error)?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next().map_err(sql_error)? {
            entries.push(FileEntry {
                entry_id: row.get(0).map_err(sql_error)?,
                path: row.get(1).map_err(sql_error)?,
                item: row.get(2).map_err(sql_error)?,
                item_revision: row.get(3).map_err(sql_error)?,
            });
        }
        drop(rows);
        drop(statement);
        let has_more = entries.len() > limit;
        entries.truncate(limit);
        let next = if has_more {
            entries.last().map(|entry| FileEntrySnapshotCursor {
                owner: owner.to_owned(),
                entry_sequence,
                content_sequence,
                after_path: entry.path.clone(),
            })
        } else {
            None
        };
        transaction.commit().map_err(sql_error)?;
        Ok(FileEntrySnapshotPage {
            entry_sequence,
            content_sequence,
            entries,
            next,
        })
    }

    /// Query current item-head metadata by prefix without returning item bytes.
    /// Continuation cursors are bound to the current owner watermark; any
    /// intervening owner commit makes the cursor stale and requires a new query.
    pub fn index_query(
        &self,
        owner: &str,
        prefix: &str,
        cursor: Option<&IndexCursor>,
        limit: usize,
    ) -> Result<IndexPage, StoreError> {
        validate_id(owner)?;
        if !prefix.is_empty() {
            validate_id(prefix)?;
        }
        if limit == 0 || limit > MAX_INDEX_PAGE {
            return Err(StoreError::Invalid(
                "index page limit is outside the supported range",
            ));
        }

        let watermark: u64 = self
            .connection
            .query_row(
                "SELECT count(*) FROM revisions WHERE owner=?1",
                params![owner],
                |row| row.get(0),
            )
            .map_err(sql_error)?;
        if let Some(cursor) = cursor {
            if cursor.owner != owner || cursor.watermark != watermark || cursor.prefix != prefix {
                return Err(StoreError::Invalid(
                    "index cursor belongs to another or stale query scope",
                ));
            }
            validate_id(&cursor.after_item)?;
            if !cursor.after_item.starts_with(prefix) {
                return Err(StoreError::Invalid(
                    "index cursor item is outside this result set",
                ));
            }
        }

        let cutoff: u64 = if watermark == 0 {
            0
        } else {
            self.connection
                .query_row(
                    "SELECT revision FROM revisions WHERE owner=?1 ORDER BY revision LIMIT 1 OFFSET ?2",
                    params![owner, watermark - 1],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql_error)?
                .ok_or(StoreError::CorruptState)?
        };
        let head_count: u64 = self
            .connection
            .query_row(
                "SELECT count(*) FROM revisions r \
                 WHERE r.owner=?1 AND r.revision<=?2 \
                   AND r.revision=(SELECT max(latest.revision) FROM revisions latest \
                                   WHERE latest.owner=r.owner AND latest.item=r.item AND latest.revision<=?2)",
                params![owner, cutoff],
                |row| row.get(0),
            )
            .map_err(sql_error)?;
        if head_count > MAX_INDEX_ENTRIES {
            return Err(StoreError::QuotaExceeded);
        }

        if let Some(cursor) = cursor {
            let anchored: bool = self
                .connection
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM revisions r \
                     WHERE r.owner=?1 AND r.item=?2 AND r.revision<=?3 \
                       AND r.revision=(SELECT max(latest.revision) FROM revisions latest \
                                       WHERE latest.owner=r.owner AND latest.item=r.item AND latest.revision<=?3) \
                       AND (?4='' OR substr(r.item,1,length(?4))=?4))",
                    params![owner, cursor.after_item, cutoff, prefix],
                    |row| row.get(0),
                )
                .map_err(sql_error)?;
            if !anchored {
                return Err(StoreError::Invalid(
                    "index cursor item is outside this result set",
                ));
            }
        }

        let mut statement = self
            .connection
            .prepare(
                "SELECT r.item,r.revision,r.digest,length(r.payload) \
                 FROM revisions r \
                 WHERE r.owner=?1 AND r.revision<=?2 \
                   AND r.revision=(SELECT max(latest.revision) FROM revisions latest \
                                   WHERE latest.owner=r.owner AND latest.item=r.item AND latest.revision<=?2) \
                   AND (?3='' OR substr(r.item,1,length(?3))=?3) \
                   AND (?4 IS NULL OR r.item>?4) \
                 ORDER BY r.item LIMIT ?5",
            )
            .map_err(sql_error)?;
        let mut rows = statement
            .query(params![
                owner,
                cutoff,
                prefix,
                cursor.map(|cursor| cursor.after_item.as_str()),
                limit + 1
            ])
            .map_err(sql_error)?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next().map_err(sql_error)? {
            entries.push(SnapshotEntry {
                item: row.get(0).map_err(sql_error)?,
                revision: row.get(1).map_err(sql_error)?,
                digest: row.get(2).map_err(sql_error)?,
                bytes: row.get(3).map_err(sql_error)?,
            });
        }
        let has_more = entries.len() > limit;
        entries.truncate(limit);
        let next = if has_more {
            entries.last().map(|entry| IndexCursor {
                owner: owner.to_owned(),
                watermark,
                prefix: prefix.to_owned(),
                after_item: entry.item.clone(),
            })
        } else {
            None
        };
        let current_at_check: bool = self
            .connection
            .query_row(
                "SELECT count(*) FROM revisions WHERE owner=?1",
                params![owner],
                |row| row.get::<_, u64>(0).map(|count| count == watermark),
            )
            .map_err(sql_error)?;
        Ok(IndexPage {
            watermark,
            coverage_complete: true,
            current_at_check,
            entries,
            next,
        })
    }

    fn watermark(&self) -> Result<u64, StoreError> {
        self.connection
            .query_row(
                "SELECT coalesce(max(revision),0) FROM revisions",
                [],
                |row| row.get(0),
            )
            .map_err(sql_error)
    }

    fn changes_after(
        &self,
        owner: &str,
        item: &str,
        position: u64,
        limit: usize,
    ) -> Result<Vec<ItemChange>, StoreError> {
        validate_id(owner)?;
        validate_id(item)?;
        let mut statement = self
            .connection
            .prepare(
                "SELECT revision,digest FROM revisions \
                 WHERE owner=?1 AND item=?2 AND revision>?3 \
                 ORDER BY revision LIMIT ?4",
            )
            .map_err(sql_error)?;
        let mut rows = statement
            .query(params![owner, item, position, limit as i64])
            .map_err(sql_error)?;
        let mut changes = Vec::new();
        while let Some(row) = rows.next().map_err(sql_error)? {
            changes.push(ItemChange {
                revision: row.get(0).map_err(sql_error)?,
                digest: row.get(1).map_err(sql_error)?,
            });
        }
        Ok(changes)
    }
}

/// Require a private, caller-owned parent and a private regular database file.
/// Create the leaf with mode 0600 before SQLite opens it, then request SQLite's
/// NOFOLLOW flag as a second check against leaf replacement. The private parent
/// also protects SQLite's WAL and SHM sidecars.
fn prepare_private_database_path(path: &Path) -> Result<PathBuf, StoreError> {
    let name = path
        .file_name()
        .filter(|name| !name.is_empty())
        .ok_or(StoreError::Invalid(
            "SQLite database path needs a file name",
        ))?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent_metadata = fs::symlink_metadata(parent)?;
    if !parent_metadata.file_type().is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.uid() != unsafe { libc::geteuid() }
        || parent_metadata.mode() & 0o7777 != 0o700
    {
        return Err(StoreError::Invalid(
            "SQLite database parent must be an owned private directory",
        ));
    }
    let canonical_parent = fs::canonicalize(parent)?;
    let canonical_metadata = fs::symlink_metadata(&canonical_parent)?;
    if !canonical_metadata.file_type().is_dir()
        || canonical_metadata.uid() != unsafe { libc::geteuid() }
        || canonical_metadata.mode() & 0o7777 != 0o700
    {
        return Err(StoreError::Invalid(
            "SQLite database parent must be an owned private directory",
        ));
    }
    let database = canonical_parent.join(name);
    match OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&database)
    {
        Ok(file) => {
            // O_CREAT applies the process umask; set the mode through the
            // securely created descriptor so restrictive umasks do not leave
            // a database unreadable to its owner.
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            validate_private_database_file(&file)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let metadata = fs::symlink_metadata(&database)?;
            if metadata.file_type().is_symlink() {
                return Err(StoreError::Invalid("SQLite database may not be a symlink"));
            }
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                .open(&database)?;
            validate_private_database_file(&file)?;
        }
        Err(error) => return Err(error.into()),
    }
    validate_sqlite_sidecars(&database)?;
    Ok(database)
}

/// Acquire one process-wide writer lease for a configured SQLite store.
/// SQLite serializes transactions, but by itself it allows separate daemon
/// processes to compete for the same store while each maintains independent
/// process-local lease state. The stable lock inode coordinates those daemon
/// instances; dropping the returned descriptor releases the lease.
fn acquire_sqlite_writer_lock(database: &Path) -> Result<File, StoreError> {
    let name = database
        .file_name()
        .filter(|name| !name.is_empty())
        .ok_or(StoreError::Invalid(
            "SQLite database path needs a file name",
        ))?;
    let mut lock_name = name.to_os_string();
    lock_name.push(".writer-lock");
    let lock_path = database.with_file_name(lock_name);
    let file = match OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&lock_path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&lock_path)?,
        Err(error) => return Err(error.into()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.nlink() != 1
        || metadata.mode() & 0o7777 != 0o600
    {
        return Err(StoreError::Invalid(
            "SQLite writer lock must be a singly-linked owned private regular file",
        ));
    }
    // SAFETY: `file` owns a valid descriptor for the lock inode. LOCK_NB
    // makes contention a typed fail-closed open error instead of a hang.
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock {
            return Err(StoreError::Invalid("SQLite provider already has a writer"));
        }
        return Err(error.into());
    }
    Ok(file)
}

fn validate_private_database_file(file: &File) -> Result<(), StoreError> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.nlink() != 1
        || metadata.mode() & 0o7777 != 0o600
    {
        return Err(StoreError::Invalid(
            "SQLite database must be a singly-linked owned private regular file",
        ));
    }
    Ok(())
}

fn validate_sqlite_sidecars(database: &Path) -> Result<(), StoreError> {
    let Some(name) = database.file_name() else {
        return Err(StoreError::Invalid(
            "SQLite database path needs a file name",
        ));
    };
    for suffix in ["-wal", "-shm"] {
        let mut sidecar_name = name.to_os_string();
        sidecar_name.push(suffix);
        let sidecar = database.with_file_name(sidecar_name);
        match fs::symlink_metadata(&sidecar) {
            Ok(metadata)
                if metadata.file_type().is_symlink()
                    || !metadata.is_file()
                    || metadata.uid() != unsafe { libc::geteuid() }
                    || metadata.nlink() != 1
                    || metadata.mode() & 0o077 != 0 =>
            {
                return Err(StoreError::Invalid(
                    "SQLite WAL sidecars must be owned private regular files",
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

impl ItemStoreProvider for SqliteItemStore {
    fn provider_get(
        &mut self,
        owner: &str,
        item: &str,
        revision: Option<u64>,
    ) -> Result<ItemValue, StoreError> {
        self.get(owner, item, revision)
    }
    fn provider_put(
        &mut self,
        owner: &str,
        item: &str,
        request_id: &str,
        expected_revision: u64,
        bytes: &[u8],
    ) -> Result<PutReceipt, StoreError> {
        self.put(owner, item, request_id, expected_revision, bytes)
    }
    fn provider_lookup_receipt(&mut self, owner: &str, request_id: &str) -> Option<PutReceipt> {
        self.lookup_receipt(owner, request_id)
    }
}

/// Expose the durable file-entry tables through the target-neutral runtime
/// provider contract. The broker supplies the authenticated owner; this
/// adapter never derives it from a path or request payload.
impl FileEntryReadProvider for SqliteItemStore {
    fn lookup(&mut self, owner: &str, path: &str) -> Result<FileEntry, BrokerFault> {
        self.lookup_file_entry(owner, path)
            .map_err(map_file_entry_provider_error)
    }

    fn feed(
        &mut self,
        owner: &str,
        cursor: Option<&FileEntryFeedCursor>,
        limit: usize,
    ) -> Result<FileEntryFeedPage, BrokerFault> {
        self.file_entry_feed(owner, cursor, limit)
            .map_err(map_file_entry_provider_error)
    }

    fn snapshot(
        &mut self,
        owner: &str,
        cursor: Option<&FileEntrySnapshotCursor>,
        limit: usize,
    ) -> Result<FileEntrySnapshotPage, BrokerFault> {
        self.file_entry_snapshot(owner, cursor, limit)
            .map_err(map_file_entry_provider_error)
    }
}

fn map_file_entry_provider_error(error: StoreError) -> BrokerFault {
    match error {
        StoreError::EntryNotFound | StoreError::NotFound => BrokerFault::NotFound,
        StoreError::EntryPathExists | StoreError::Conflict { .. } => BrokerFault::Conflict,
        StoreError::Invalid(_) | StoreError::InvalidPosition => BrokerFault::InvalidRequest,
        StoreError::QuotaExceeded => BrokerFault::ResourceExhausted,
        StoreError::Io(_)
        | StoreError::CorruptState
        | StoreError::ClockRegression
        | StoreError::RequestIdConflict
        | StoreError::HandleClosed
        | StoreError::IncarnationMismatch
        | StoreError::LeaseExpired
        | StoreError::LeaseDenied
        | StoreError::LeaseTableFull => BrokerFault::Unavailable,
    }
}

impl ItemStoreProvider for crate::ozmafs::LocalItemStore {
    fn provider_get(
        &mut self,
        owner: &str,
        item: &str,
        revision: Option<u64>,
    ) -> Result<ItemValue, StoreError> {
        self.get(owner, item, revision)
    }
    fn provider_put(
        &mut self,
        owner: &str,
        item: &str,
        request_id: &str,
        expected_revision: u64,
        bytes: &[u8],
    ) -> Result<PutReceipt, StoreError> {
        self.put(owner, item, request_id, expected_revision, bytes)
    }
    fn provider_lookup_receipt(&mut self, owner: &str, request_id: &str) -> Option<PutReceipt> {
        self.lookup_receipt(owner, request_id)
    }
}

fn validate_view_limit(limit: usize) -> Result<(), StoreError> {
    if !(1..=128).contains(&limit) {
        return Err(StoreError::Invalid("view limit must be between 1 and 128"));
    }
    Ok(())
}

fn validate_lease_ttl(ttl_ms: u64) -> Result<(), StoreError> {
    if ttl_ms == 0 || ttl_ms > MAX_SQLITE_OPEN_TTL_MS {
        return Err(StoreError::Invalid("lease ttl"));
    }
    Ok(())
}

fn random_incarnation() -> Result<String, StoreError> {
    let mut bytes = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        write!(&mut encoded, "{byte:02x}").map_err(|_| StoreError::CorruptState)?;
    }
    Ok(encoded)
}

fn receipt(
    request_id: &str,
    revision: Option<u64>,
    current: Option<u64>,
) -> Result<PutReceipt, StoreError> {
    Ok(PutReceipt {
        request_id: request_id.to_owned(),
        revision,
        outcome: match (revision, current) {
            (Some(_), None) => ReceiptOutcome::Committed,
            (None, Some(current_revision)) => ReceiptOutcome::Conflict { current_revision },
            _ => return Err(StoreError::CorruptState),
        },
    })
}

fn operation_result(
    request_id: &str,
    revision: Option<u64>,
    current: Option<u64>,
) -> Result<PutReceipt, StoreError> {
    let result = receipt(request_id, revision, current)?;
    match result.outcome {
        ReceiptOutcome::Committed => Ok(result),
        ReceiptOutcome::Conflict { current_revision } => {
            Err(StoreError::Conflict { current_revision })
        }
        ReceiptOutcome::QuotaExceeded => Err(StoreError::QuotaExceeded),
    }
}

fn validate_id(value: &str) -> Result<(), StoreError> {
    if value.is_empty() || value.len() > 128 || !value.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(StoreError::Invalid(
            "identifier must be 1..128 printable ASCII bytes",
        ));
    }
    Ok(())
}

struct EntryChangeDraft<'a> {
    kind: FileEntryChangeKind,
    entry_id: u64,
    old_path: Option<&'a str>,
    path: &'a str,
    item: &'a str,
    item_revision: u64,
    replaced_entry_id: Option<u64>,
}

fn append_file_entry_change(
    transaction: &rusqlite::Transaction<'_>,
    owner: &str,
    owner_limit: u64,
    global_limit: u64,
    change: EntryChangeDraft<'_>,
) -> Result<(), StoreError> {
    let next: u64 = transaction
        .query_row(
            "SELECT COALESCE(MAX(sequence),0)+1 FROM file_entry_changes WHERE owner=?1",
            params![owner],
            |row| row.get(0),
        )
        .map_err(sql_error)?;
    let total: u64 = transaction
        .query_row("SELECT count(*) FROM file_entry_changes", [], |row| {
            row.get(0)
        })
        .map_err(sql_error)?;
    if next > owner_limit || total >= global_limit {
        return Err(StoreError::QuotaExceeded);
    }
    transaction
        .execute(
            "INSERT INTO file_entry_changes(\
               owner,sequence,kind,entry_id,old_path,path,item,item_revision,replaced_entry_id\
             ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                owner,
                next,
                entry_change_kind_name(change.kind),
                change.entry_id,
                change.old_path,
                change.path,
                change.item,
                change.item_revision,
                change.replaced_entry_id,
            ],
        )
        .map_err(sql_error)?;
    Ok(())
}

fn entry_change_kind_name(kind: FileEntryChangeKind) -> &'static str {
    match kind {
        FileEntryChangeKind::Created => "created",
        FileEntryChangeKind::Moved => "moved",
        FileEntryChangeKind::Replaced => "replaced",
    }
}

fn parse_entry_change_kind(kind: &str) -> Result<FileEntryChangeKind, StoreError> {
    match kind {
        "created" => Ok(FileEntryChangeKind::Created),
        "moved" => Ok(FileEntryChangeKind::Moved),
        "replaced" => Ok(FileEntryChangeKind::Replaced),
        _ => Err(StoreError::CorruptState),
    }
}

fn sqlite_file_entry_fingerprint(
    operation: &str,
    owner: &str,
    args: &[&str],
    replace: bool,
) -> String {
    let mut hash = Sha256::new();
    for value in std::iter::once(operation)
        .chain(std::iter::once(owner))
        .chain(args.iter().copied())
    {
        hash.update((value.len() as u32).to_be_bytes());
        hash.update(value.as_bytes());
    }
    hash.update([u8::from(replace)]);
    format!("{:x}", hash.finalize())
}

fn find_file_entry_receipt(
    transaction: &Transaction<'_>,
    owner: &str,
    request_id: &str,
    fingerprint: &str,
) -> Result<Option<FileEntry>, StoreError> {
    let receipt: Option<(String, String)> = transaction.query_row(
        "SELECT fingerprint,response_json FROM file_entry_receipts WHERE owner=?1 AND request_id=?2",
        params![owner, request_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional().map_err(sql_error)?;
    let Some((stored_fingerprint, response)) = receipt else {
        return Ok(None);
    };
    if stored_fingerprint != fingerprint {
        return Err(StoreError::RequestIdConflict);
    }
    serde_json::from_str(&response)
        .map(Some)
        .map_err(|_| StoreError::CorruptState)
}

fn ensure_file_entry_receipt_capacity(transaction: &Transaction<'_>) -> Result<(), StoreError> {
    let count: u64 = transaction
        .query_row("SELECT count(*) FROM file_entry_receipts", [], |row| {
            row.get(0)
        })
        .map_err(sql_error)?;
    if count >= MAX_RECEIPTS {
        return Err(StoreError::QuotaExceeded);
    }
    Ok(())
}

fn insert_file_entry_receipt(
    transaction: &Transaction<'_>,
    owner: &str,
    request_id: &str,
    fingerprint: &str,
    response: &FileEntry,
) -> Result<(), StoreError> {
    let response = serde_json::to_string(response).map_err(|_| StoreError::CorruptState)?;
    transaction.execute(
        "INSERT INTO file_entry_receipts(owner,request_id,fingerprint,response_json) VALUES(?1,?2,?3,?4)",
        params![owner, request_id, fingerprint, response],
    ).map_err(sql_error)?;
    Ok(())
}

fn sql_error(error: rusqlite::Error) -> StoreError {
    StoreError::Io(format!("sqlite provider: {error}"))
}

#[cfg(test)]
fn maybe_crash_file_entry_transaction(stage: FileEntryTransactionStage) {
    let requested = match stage {
        FileEntryTransactionStage::DestinationDeleted => "destination_deleted",
        FileEntryTransactionStage::EntryWritten => "entry_written",
        FileEntryTransactionStage::ChangeWritten => "change_written",
        FileEntryTransactionStage::ReceiptWritten => "receipt_written",
        FileEntryTransactionStage::Committed => "committed",
    };
    if std::env::var("OZMA_SQLITE_FILE_ENTRY_CRASH_STAGE").as_deref() == Ok(requested) {
        // Skip rusqlite/Rust destructors: the next process must recover the
        // transaction from SQLite's WAL after an abrupt process termination.
        unsafe { libc::_exit(73) }
    }
}

#[cfg(not(test))]
fn maybe_crash_file_entry_transaction(_stage: FileEntryTransactionStage) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ozmafs::ReceiptOutcome;
    use std::fs;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn private_dir(path: &Path) {
        fs::create_dir_all(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn path(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "ozmafs-sqlite-{}-{label}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    enum FileEntryMutationVectorStore {
        Local {
            root: PathBuf,
            store: Option<LocalItemStore>,
        },
        Sqlite {
            database: PathBuf,
            store: Option<SqliteItemStore>,
        },
    }

    impl FileEntryMutationVectorStore {
        fn local(root: PathBuf) -> Self {
            private_dir(&root);
            Self::Local {
                store: Some(LocalItemStore::open(&root).unwrap()),
                root,
            }
        }

        fn sqlite(database: PathBuf) -> Self {
            private_dir(database.parent().unwrap());
            Self::Sqlite {
                store: Some(SqliteItemStore::open(&database).unwrap()),
                database,
            }
        }

        fn seed(&mut self, owner: &str, item: &str, path: &str, payload: &[u8]) -> u64 {
            let request_id = format!("mutation-seed-{owner}-{item}");
            match self {
                Self::Local { store, .. } => {
                    let store = store.as_mut().unwrap();
                    let revision = store
                        .put(owner, item, &request_id, 0, payload)
                        .unwrap()
                        .revision
                        .unwrap();
                    store.create_file_entry(owner, path, item, false).unwrap();
                    revision
                }
                Self::Sqlite { store, .. } => {
                    let store = store.as_mut().unwrap();
                    let revision = store
                        .put(owner, item, &request_id, 0, payload)
                        .unwrap()
                        .revision
                        .unwrap();
                    store.create_file_entry(owner, path, item, false).unwrap();
                    revision
                }
            }
        }

        fn reopen(&mut self) {
            match self {
                Self::Local { root, store } => {
                    drop(store.take());
                    *store = Some(LocalItemStore::open(root).unwrap());
                }
                Self::Sqlite { database, store } => {
                    drop(store.take());
                    *store = Some(SqliteItemStore::open(database).unwrap());
                }
            }
        }

        fn apply(&mut self, operation: &serde_json::Value) -> Result<FileEntry, StoreError> {
            let owner = operation["owner"].as_str().unwrap();
            let request_id = operation["request_id"].as_str().unwrap();
            let kind = operation["kind"].as_str().unwrap();
            let apply = |store: &mut dyn FileEntryMutationRequestStore| match kind {
                "create" => store.create(
                    owner,
                    request_id,
                    operation["path"].as_str().unwrap(),
                    operation["item"].as_str().unwrap(),
                    operation["replace"].as_bool().unwrap(),
                ),
                "move" => store.move_entry(
                    owner,
                    request_id,
                    operation["from"].as_str().unwrap(),
                    operation["to"].as_str().unwrap(),
                    operation["replace"].as_bool().unwrap(),
                ),
                unknown => panic!("unknown file-entry mutation kind {unknown}"),
            };
            match self {
                Self::Local { store, .. } => apply(store.as_mut().unwrap()),
                Self::Sqlite { store, .. } => apply(store.as_mut().unwrap()),
            }
        }

        fn entries(&mut self, owner: &str) -> serde_json::Value {
            let entries = match self {
                Self::Local { store, .. } => {
                    store
                        .as_mut()
                        .unwrap()
                        .file_entry_snapshot(owner, None, 128)
                        .unwrap()
                        .entries
                }
                Self::Sqlite { store, .. } => {
                    store
                        .as_mut()
                        .unwrap()
                        .file_entry_snapshot(owner, None, 128)
                        .unwrap()
                        .entries
                }
            };
            serde_json::Value::Array(
                entries
                    .iter()
                    .map(|entry| {
                        serde_json::json!({
                            "path": entry.path,
                            "item": entry.item,
                            "item_revision": entry.item_revision,
                        })
                    })
                    .collect(),
            )
        }

        fn changes(&mut self, owner: &str) -> serde_json::Value {
            let changes = match self {
                Self::Local { store, .. } => {
                    store
                        .as_mut()
                        .unwrap()
                        .file_entry_feed(owner, None, 128)
                        .unwrap()
                        .entries
                }
                Self::Sqlite { store, .. } => {
                    store
                        .as_mut()
                        .unwrap()
                        .file_entry_feed(owner, None, 128)
                        .unwrap()
                        .entries
                }
            };
            serde_json::Value::Array(
                changes
                    .iter()
                    .map(|change| {
                        serde_json::json!({
                            "kind": serde_json::to_value(change.kind).unwrap(),
                            "old_path": change.old_path,
                            "path": change.path,
                            "item": change.item,
                        })
                    })
                    .collect(),
            )
        }
    }

    trait FileEntryMutationRequestStore {
        fn create(
            &mut self,
            owner: &str,
            request_id: &str,
            path: &str,
            item: &str,
            replace: bool,
        ) -> Result<FileEntry, StoreError>;

        fn move_entry(
            &mut self,
            owner: &str,
            request_id: &str,
            from: &str,
            to: &str,
            replace: bool,
        ) -> Result<FileEntry, StoreError>;
    }

    impl FileEntryMutationRequestStore for LocalItemStore {
        fn create(
            &mut self,
            owner: &str,
            request_id: &str,
            path: &str,
            item: &str,
            replace: bool,
        ) -> Result<FileEntry, StoreError> {
            self.create_file_entry_with_request(owner, request_id, path, item, replace)
        }

        fn move_entry(
            &mut self,
            owner: &str,
            request_id: &str,
            from: &str,
            to: &str,
            replace: bool,
        ) -> Result<FileEntry, StoreError> {
            self.move_file_entry_with_request(owner, request_id, from, to, replace)
        }
    }

    impl FileEntryMutationRequestStore for SqliteItemStore {
        fn create(
            &mut self,
            owner: &str,
            request_id: &str,
            path: &str,
            item: &str,
            replace: bool,
        ) -> Result<FileEntry, StoreError> {
            self.create_file_entry_with_request(owner, request_id, path, item, replace)
        }

        fn move_entry(
            &mut self,
            owner: &str,
            request_id: &str,
            from: &str,
            to: &str,
            replace: bool,
        ) -> Result<FileEntry, StoreError> {
            self.move_file_entry_with_request(owner, request_id, from, to, replace)
        }
    }

    const SQLITE_CRASH_CHILD_DB: &str = "OZMA_SQLITE_CRASH_CHILD_DB";
    const SQLITE_FILE_ENTRY_CRASH_DB: &str = "OZMA_SQLITE_FILE_ENTRY_CRASH_DB";
    const SQLITE_FILE_ENTRY_CRASH_OPERATION: &str = "OZMA_SQLITE_FILE_ENTRY_CRASH_OPERATION";
    const SQLITE_FILE_ENTRY_CRASH_STAGE: &str = "OZMA_SQLITE_FILE_ENTRY_CRASH_STAGE";
    const SQLITE_LOCK_CHILD_DB: &str = "OZMA_SQLITE_LOCK_CHILD_DB";
    const SQLITE_LOCK_CHILD_MODE: &str = "OZMA_SQLITE_LOCK_CHILD_MODE";

    #[test]
    fn sqlite_file_entry_crash_child() {
        let Some(database) = std::env::var_os(SQLITE_FILE_ENTRY_CRASH_DB) else {
            return;
        };
        let operation = std::env::var(SQLITE_FILE_ENTRY_CRASH_OPERATION).unwrap();
        let mut store = SqliteItemStore::open(database).unwrap();
        match operation.as_str() {
            "create" => {
                store
                    .create_file_entry("alice", "/new", "source", false)
                    .unwrap();
            }
            "create_replace" => {
                store
                    .create_file_entry("alice", "/dst", "source", true)
                    .unwrap();
            }
            "move_replace" => {
                store
                    .move_file_entry("alice", "/src", "/dst", true)
                    .unwrap();
            }
            "create_request" => {
                store
                    .create_file_entry_with_request(
                        "alice",
                        "crash-request-1",
                        "/new",
                        "source",
                        false,
                    )
                    .unwrap();
            }
            "move_request" => {
                store
                    .move_file_entry_with_request(
                        "alice",
                        "crash-request-1",
                        "/src",
                        "/archive",
                        false,
                    )
                    .unwrap();
            }
            _ => panic!("unknown SQLite file-entry crash operation"),
        }
        unsafe { libc::_exit(74) }
    }

    #[test]
    fn sqlite_writer_lock_child_probe() {
        let Some(database) = std::env::var_os(SQLITE_LOCK_CHILD_DB) else {
            return;
        };
        let mode = std::env::var(SQLITE_LOCK_CHILD_MODE).unwrap();
        let status = match SqliteItemStore::open(database) {
            Ok(store) if mode == "available" => {
                drop(store);
                73
            }
            Err(StoreError::Invalid("SQLite provider already has a writer"))
                if mode == "locked" =>
            {
                71
            }
            _ => 72,
        };
        unsafe { libc::_exit(status) }
    }

    #[test]
    fn sqlite_writer_lock_rejects_second_process_and_releases_on_close() {
        let base = path("writer-lock-process");
        private_dir(&base);
        let database = base.join("items.sqlite");
        let store = SqliteItemStore::open(&database).unwrap();

        let probe = |mode: &str| {
            Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg("sqlite_item_store::tests::sqlite_writer_lock_child_probe")
                .env(SQLITE_LOCK_CHILD_DB, &database)
                .env(SQLITE_LOCK_CHILD_MODE, mode)
                .status()
                .unwrap()
        };
        assert_eq!(probe("locked").code(), Some(71));
        drop(store);
        assert_eq!(probe("available").code(), Some(73));
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn sqlite_crash_child_commits_without_returning_reply() {
        let Some(database) = std::env::var_os(SQLITE_CRASH_CHILD_DB) else {
            return;
        };
        let mut store = SqliteItemStore::open(database).unwrap();
        store
            .put("owner", "item", "lost-reply", 0, b"committed-before-crash")
            .unwrap();

        // Simulate process termination after SQLite reports transaction commit
        // but before the caller receives the response. Bypass Rust destructors
        // so the WAL is recovered by the next process open.
        unsafe { libc::_exit(73) }
    }

    #[test]
    fn sqlite_process_crash_after_commit_preserves_receipt_and_exact_retry() {
        let base = path("process-crash");
        private_dir(&base);
        let database = base.join("items.sqlite");
        let child = Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("sqlite_item_store::tests::sqlite_crash_child_commits_without_returning_reply")
            .env(SQLITE_CRASH_CHILD_DB, &database)
            .status()
            .unwrap();
        assert_eq!(child.code(), Some(73));

        let mut reopened = SqliteItemStore::open(&database).unwrap();
        let value = reopened.get("owner", "item", None).unwrap();
        assert_eq!(value.bytes, b"committed-before-crash");
        assert_eq!(value.revision, 1);
        let original = reopened.lookup_receipt("owner", "lost-reply").unwrap();
        assert_eq!(original.revision, Some(value.revision));
        assert_eq!(original.outcome, ReceiptOutcome::Committed);

        let replay = reopened
            .put("owner", "item", "lost-reply", 0, b"committed-before-crash")
            .unwrap();
        assert_eq!(replay, original);
        let after_replay = reopened.get("owner", "item", None).unwrap();
        assert_eq!(after_replay.revision, value.revision);
        assert_eq!(after_replay.bytes, value.bytes);

        drop(reopened);
        fs::remove_dir_all(base).unwrap();
    }

    fn seed_file_entry_crash_database(database: &Path) {
        let mut store = SqliteItemStore::open(database).unwrap();
        store
            .put("alice", "source", "source-put", 0, b"source-bytes")
            .unwrap();
        store
            .put("alice", "displaced", "displaced-put", 0, b"displaced-bytes")
            .unwrap();
        store
            .put("bob", "foreign", "foreign-put", 0, b"foreign-bytes")
            .unwrap();
        store
            .create_file_entry("alice", "/src", "source", false)
            .unwrap();
        store
            .create_file_entry("alice", "/dst", "displaced", false)
            .unwrap();
        store
            .create_file_entry("bob", "/sentinel", "foreign", false)
            .unwrap();
    }

    type ReceiptSnapshotRow = (
        String,
        String,
        String,
        u64,
        String,
        u64,
        Option<u64>,
        Option<u64>,
        String,
    );
    type FileEntryChangeSnapshotRow = (
        String,
        u64,
        String,
        u64,
        Option<String>,
        String,
        String,
        u64,
        Option<u64>,
    );

    fn sqlite_file_entry_state_dump(store: &SqliteItemStore) -> String {
        let revisions: Vec<(String, String, u64, String, Vec<u8>)> = store
            .connection
            .prepare("SELECT owner,item,revision,digest,payload FROM revisions ORDER BY revision")
            .unwrap()
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let heads: Vec<(String, String, u64)> = store
            .connection
            .prepare("SELECT owner,item,revision FROM heads ORDER BY owner,item")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let receipts: Vec<ReceiptSnapshotRow> = store
            .connection
            .prepare("SELECT owner,request_id,item,expected_revision,digest,payload_bytes,result_revision,current_revision,outcome FROM receipts ORDER BY owner,request_id")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?, row.get(6)?, row.get(7)?, row.get(8)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let entries: Vec<(u64, String, String, String)> = store
            .connection
            .prepare("SELECT entry_id,owner,path,item FROM file_entries ORDER BY owner,path")
            .unwrap()
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let changes: Vec<FileEntryChangeSnapshotRow> = store
            .connection
            .prepare("SELECT owner,sequence,kind,entry_id,old_path,path,item,item_revision,replaced_entry_id FROM file_entry_changes ORDER BY owner,sequence")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?, row.get(6)?, row.get(7)?, row.get(8)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let integrity: String = store
            .connection
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .unwrap();
        format!("{revisions:?}\n{heads:?}\n{receipts:?}\n{entries:?}\n{changes:?}\n{integrity}")
    }

    #[test]
    fn sqlite_file_entry_process_crashes_recover_complete_transactions() {
        let cases = [
            ("create", "entry_written", false),
            ("create", "change_written", false),
            ("create", "committed", true),
            ("create_replace", "destination_deleted", false),
            ("create_replace", "entry_written", false),
            ("create_replace", "change_written", false),
            ("create_replace", "committed", true),
            ("move_replace", "destination_deleted", false),
            ("move_replace", "entry_written", false),
            ("move_replace", "change_written", false),
            ("move_replace", "committed", true),
            ("create_request", "change_written", false),
            ("create_request", "receipt_written", false),
            ("create_request", "committed", true),
            ("move_request", "change_written", false),
            ("move_request", "receipt_written", false),
            ("move_request", "committed", true),
        ];

        for (operation, stage, committed) in cases {
            let base = path(&format!("file-entry-crash-{operation}-{stage}"));
            private_dir(&base);
            let database = base.join("items.sqlite");
            seed_file_entry_crash_database(&database);
            let baseline = {
                let store = SqliteItemStore::open(&database).unwrap();
                sqlite_file_entry_state_dump(&store)
            };

            let expected_database = base.join("expected.sqlite");
            seed_file_entry_crash_database(&expected_database);
            {
                let mut expected = SqliteItemStore::open(&expected_database).unwrap();
                match operation {
                    "create" => expected
                        .create_file_entry("alice", "/new", "source", false)
                        .unwrap(),
                    "create_replace" => expected
                        .create_file_entry("alice", "/dst", "source", true)
                        .unwrap(),
                    "move_replace" => expected
                        .move_file_entry("alice", "/src", "/dst", true)
                        .unwrap(),
                    "create_request" => expected
                        .create_file_entry_with_request(
                            "alice",
                            "crash-request-1",
                            "/new",
                            "source",
                            false,
                        )
                        .unwrap(),
                    "move_request" => expected
                        .move_file_entry_with_request(
                            "alice",
                            "crash-request-1",
                            "/src",
                            "/archive",
                            false,
                        )
                        .unwrap(),
                    _ => unreachable!(),
                };
            }
            let expected = {
                let store = SqliteItemStore::open(&expected_database).unwrap();
                sqlite_file_entry_state_dump(&store)
            };

            let child = Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg("sqlite_item_store::tests::sqlite_file_entry_crash_child")
                .env(SQLITE_FILE_ENTRY_CRASH_DB, &database)
                .env(SQLITE_FILE_ENTRY_CRASH_OPERATION, operation)
                .env(SQLITE_FILE_ENTRY_CRASH_STAGE, stage)
                .status()
                .unwrap();
            assert_eq!(child.code(), Some(73), "{operation} at {stage}");

            let mut reopened = SqliteItemStore::open(&database).unwrap();
            let recovered = sqlite_file_entry_state_dump(&reopened);
            assert_eq!(
                recovered,
                if committed { expected } else { baseline },
                "{operation} at {stage}"
            );
            if operation.ends_with("_request") {
                let first = if operation == "create_request" {
                    reopened
                        .create_file_entry_with_request(
                            "alice",
                            "crash-request-1",
                            "/new",
                            "source",
                            false,
                        )
                        .unwrap()
                } else {
                    reopened
                        .move_file_entry_with_request(
                            "alice",
                            "crash-request-1",
                            "/src",
                            "/archive",
                            false,
                        )
                        .unwrap()
                };
                let before_replay = sqlite_file_entry_state_dump(&reopened);
                let replay = if operation == "create_request" {
                    reopened
                        .create_file_entry_with_request(
                            "alice",
                            "crash-request-1",
                            "/new",
                            "source",
                            false,
                        )
                        .unwrap()
                } else {
                    reopened
                        .move_file_entry_with_request(
                            "alice",
                            "crash-request-1",
                            "/src",
                            "/archive",
                            false,
                        )
                        .unwrap()
                };
                assert_eq!(first, replay, "exact retry after {operation} at {stage}");
                assert_eq!(sqlite_file_entry_state_dump(&reopened), before_replay);
            }
            drop(reopened);
            fs::remove_dir_all(base).unwrap();
        }
    }

    #[test]
    fn sqlite_and_local_provider_share_put_get_and_receipt_contract() {
        let base = path("parity");
        private_dir(&base);
        let mut sql = SqliteItemStore::open(base.join("items.sqlite")).unwrap();
        let mut local = crate::ozmafs::LocalItemStore::open(base.join("local")).unwrap();
        let sql_first = sql
            .provider_put("owner", "item", "first", 0, b"value")
            .unwrap();
        let local_first = local
            .provider_put("owner", "item", "first", 0, b"value")
            .unwrap();
        assert_eq!(sql_first.outcome, ReceiptOutcome::Committed);
        assert_eq!(local_first.outcome, ReceiptOutcome::Committed);
        assert_eq!(
            sql.provider_get("owner", "item", None).unwrap().bytes,
            local.provider_get("owner", "item", None).unwrap().bytes
        );
        let sql_replay = sql
            .provider_put("owner", "item", "first", 0, b"value")
            .unwrap();
        assert_eq!(sql_replay.revision, sql_first.revision);
        assert_eq!(
            sql.provider_lookup_receipt("owner", "first"),
            Some(sql_first)
        );
        let sql_stale = sql.provider_put("owner", "item", "stale", 0, b"wrong");
        let local_stale = local.provider_put("owner", "item", "stale", 0, b"wrong");
        assert!(matches!(
            sql_stale,
            Err(StoreError::Conflict {
                current_revision: 1
            })
        ));
        assert!(matches!(
            local_stale,
            Err(StoreError::Conflict {
                current_revision: 1
            })
        ));
        let sql_stale_receipt = sql.provider_lookup_receipt("owner", "stale").unwrap();
        assert_eq!(
            sql_stale_receipt.outcome,
            ReceiptOutcome::Conflict {
                current_revision: 1
            }
        );
        drop(sql);
        let mut reopened = SqliteItemStore::open(base.join("items.sqlite")).unwrap();
        assert_eq!(
            reopened.provider_lookup_receipt("owner", "stale"),
            Some(sql_stale_receipt)
        );
        assert!(matches!(
            reopened.provider_put("owner", "item", "stale", 0, b"wrong"),
            Err(StoreError::Conflict {
                current_revision: 1
            })
        ));
        assert_eq!(
            reopened.provider_get("owner", "item", None).unwrap().bytes,
            b"value"
        );
        drop(reopened);
        drop(local);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn sqlite_provider_matches_shared_storage_vector_across_reopen() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/storage-provider-v1.json"
        ))
        .unwrap();
        assert_eq!(vector["vector_version"], 1);
        assert_eq!(vector["process_reopen_before_replay"], true);
        let owner = vector["scope"]["owner"].as_str().unwrap();
        let item = vector["scope"]["item"].as_str().unwrap();
        let decode = |value: &serde_json::Value| {
            let hex = value.as_str().unwrap();
            assert_eq!(hex.len() % 2, 0);
            hex.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };

        let base = path("shared-vector");
        private_dir(&base);
        let database = base.join("items.sqlite");
        let mut store = SqliteItemStore::open(&database).unwrap();
        assert!(matches!(
            store.get(owner, item, None),
            Err(StoreError::NotFound)
        ));

        let put = &vector["put"];
        let payload = decode(&put["payload_hex"]);
        let committed = store
            .put(
                owner,
                item,
                put["request_id"].as_str().unwrap(),
                put["expected_revision"].as_u64().unwrap(),
                &payload,
            )
            .unwrap();
        assert_eq!(put["outcome"], "committed");
        assert_eq!(committed.outcome, ReceiptOutcome::Committed);
        assert_eq!(committed.revision, Some(put["revision"].as_u64().unwrap()));
        let stored = store.get(owner, item, None).unwrap();
        assert_eq!(stored.revision, put["revision"].as_u64().unwrap());
        assert_eq!(stored.digest, put["sha256"].as_str().unwrap());
        assert_eq!(stored.bytes, payload);
        drop(store);

        let replay = &vector["replay"];
        let stale = &vector["stale_put"];
        let mut reopened = SqliteItemStore::open(&database).unwrap();
        assert_eq!(reopened.get(owner, item, None).unwrap().bytes, payload);
        let replayed = reopened
            .put(
                owner,
                item,
                replay["request_id"].as_str().unwrap(),
                replay["expected_revision"].as_u64().unwrap(),
                &decode(&replay["payload_hex"]),
            )
            .unwrap();
        assert_eq!(replay["outcome"], "committed");
        assert_eq!(replayed, committed);
        assert_eq!(
            reopened.lookup_receipt(owner, replay["request_id"].as_str().unwrap()),
            Some(committed)
        );

        let stale_request = stale["request_id"].as_str().unwrap();
        let stale_result = reopened.put(
            owner,
            item,
            stale_request,
            stale["expected_revision"].as_u64().unwrap(),
            &decode(&stale["payload_hex"]),
        );
        assert_eq!(stale["outcome"], "conflict");
        assert!(matches!(
            stale_result,
            Err(StoreError::Conflict { current_revision })
                if current_revision == stale["current_revision"].as_u64().unwrap()
        ));
        assert_eq!(
            reopened.lookup_receipt(owner, stale_request),
            Some(PutReceipt {
                request_id: stale_request.to_owned(),
                revision: None,
                outcome: ReceiptOutcome::Conflict {
                    current_revision: stale["current_revision"].as_u64().unwrap(),
                },
            })
        );
        let unchanged = reopened.get(owner, item, None).unwrap();
        assert_eq!(
            unchanged.revision,
            stale["current_revision"].as_u64().unwrap()
        );
        assert_eq!(unchanged.bytes, payload);
        drop(reopened);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn changed_request_id_body_conflicts_after_reopen_across_rust_providers() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/storage-request-id-conflict-v1.json"
        ))
        .unwrap();
        assert_eq!(vector["vector_version"], 1);
        assert_eq!(vector["process_reopen_before_conflict"], true);
        let owner = vector["scope"]["owner"].as_str().unwrap();
        let item = vector["scope"]["item"].as_str().unwrap();
        let committed = &vector["commit"];
        let changed = &vector["changed_replay"];
        let payload = |value: &serde_json::Value| {
            value
                .as_str()
                .unwrap()
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let base = path("request-id-changed-body");
        private_dir(&base);

        let local_path = base.join("local");
        let mut local = crate::ozmafs::LocalItemStore::open(&local_path).unwrap();
        let local_commit = local
            .provider_put(
                owner,
                item,
                committed["request_id"].as_str().unwrap(),
                committed["expected_revision"].as_u64().unwrap(),
                &payload(&committed["payload_hex"]),
            )
            .unwrap();
        assert_eq!(
            local_commit.revision,
            Some(committed["revision"].as_u64().unwrap())
        );
        drop(local);
        let mut local = crate::ozmafs::LocalItemStore::open(&local_path).unwrap();
        assert_eq!(
            local.provider_put(
                owner,
                item,
                changed["request_id"].as_str().unwrap(),
                changed["expected_revision"].as_u64().unwrap(),
                &payload(&changed["payload_hex"]),
            ),
            Err(StoreError::RequestIdConflict)
        );
        assert_eq!(
            local.provider_lookup_receipt(owner, committed["request_id"].as_str().unwrap()),
            Some(local_commit.clone())
        );
        let local_value = local.provider_get(owner, item, None).unwrap();
        assert_eq!(
            local_value.revision,
            vector["expected_state"]["revision"].as_u64().unwrap()
        );
        assert_eq!(
            local_value.bytes,
            payload(&vector["expected_state"]["payload_hex"])
        );
        drop(local);

        let database = base.join("items.sqlite");
        let mut sqlite = SqliteItemStore::open(&database).unwrap();
        let sqlite_commit = sqlite
            .provider_put(
                owner,
                item,
                committed["request_id"].as_str().unwrap(),
                committed["expected_revision"].as_u64().unwrap(),
                &payload(&committed["payload_hex"]),
            )
            .unwrap();
        assert_eq!(sqlite_commit.revision, local_commit.revision);
        drop(sqlite);
        let mut sqlite = SqliteItemStore::open(&database).unwrap();
        assert_eq!(
            sqlite.provider_put(
                owner,
                item,
                changed["request_id"].as_str().unwrap(),
                changed["expected_revision"].as_u64().unwrap(),
                &payload(&changed["payload_hex"]),
            ),
            Err(StoreError::RequestIdConflict)
        );
        assert_eq!(
            sqlite.provider_lookup_receipt(owner, committed["request_id"].as_str().unwrap()),
            Some(sqlite_commit)
        );
        let sqlite_value = sqlite.provider_get(owner, item, None).unwrap();
        assert_eq!(
            sqlite_value.revision,
            vector["expected_state"]["revision"].as_u64().unwrap()
        );
        assert_eq!(
            sqlite_value.bytes,
            payload(&vector["expected_state"]["payload_hex"])
        );
        drop(sqlite);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn sqlite_receipt_capacity_matches_shared_vector_and_retries_after_reclaim() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/ozmafs-receipt-capacity-v1.json"
        ))
        .unwrap();
        assert_eq!(vector["receipt_capacity"].as_u64(), Some(MAX_RECEIPTS));
        let owner = vector["scope"]["owner"].as_str().unwrap();
        let item = vector["scope"]["item"].as_str().unwrap();
        let seed = &vector["seed_commit"];
        let unseen = &vector["unseen_put"];
        let decode = |field: &serde_json::Value| {
            field
                .as_str()
                .unwrap()
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let base = path("receipt-capacity-vector");
        private_dir(&base);
        let database = base.join("items.sqlite");
        let mut store = SqliteItemStore::open(&database).unwrap();
        let committed = store
            .put(
                owner,
                item,
                seed["request_id"].as_str().unwrap(),
                0,
                &decode(&seed["payload_hex"]),
            )
            .unwrap();
        assert_eq!(committed.revision, Some(1));
        {
            let transaction = store.connection.transaction().unwrap();
            let fixture = &vector["fixture_receipts"];
            for index in 0..fixture["count"].as_u64().unwrap() {
                transaction.execute(
                    "INSERT INTO receipts(owner,request_id,item,expected_revision,digest,payload_bytes,result_revision,current_revision) VALUES(?1,?2,'fixture',0,?3,0,NULL,0)",
                    params![owner, format!("{}{index}", fixture["request_id_prefix"].as_str().unwrap()), "0".repeat(64)],
                ).unwrap();
            }
            transaction.commit().unwrap();
        }
        let state = |store: &SqliteItemStore| {
            let receipts: u64 = store
                .connection
                .query_row("SELECT count(*) FROM receipts", [], |row| row.get(0))
                .unwrap();
            let items: u64 = store
                .connection
                .query_row("SELECT count(*) FROM heads", [], |row| row.get(0))
                .unwrap();
            let revisions: u64 = store
                .connection
                .query_row("SELECT count(*) FROM revisions", [], |row| row.get(0))
                .unwrap();
            let bytes: u64 = store
                .connection
                .query_row(
                    "SELECT coalesce(sum(length(payload)),0) FROM revisions",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            (receipts, items, revisions, bytes)
        };
        let full_expected = &vector["full_state"];
        let full = (
            full_expected["receipt_count"].as_u64().unwrap(),
            full_expected["item_count"].as_u64().unwrap(),
            full_expected["revision_count"].as_u64().unwrap(),
            full_expected["stored_payload_bytes"].as_u64().unwrap(),
        );
        assert_eq!(vector["denial_state_unchanged"], true);
        assert_eq!(state(&store), full);
        assert_eq!(
            store
                .put(
                    owner,
                    item,
                    seed["request_id"].as_str().unwrap(),
                    0,
                    &decode(&seed["payload_hex"])
                )
                .unwrap(),
            committed
        );
        let unseen_id = unseen["request_id"].as_str().unwrap();
        let unseen_item = unseen["item"].as_str().unwrap();
        let unseen_bytes = decode(&unseen["payload_hex"]);
        assert_eq!(
            store.put(owner, unseen_item, unseen_id, 0, &unseen_bytes),
            Err(StoreError::QuotaExceeded)
        );
        assert_eq!(state(&store), full);
        drop(store);
        let mut reopened = SqliteItemStore::open(&database).unwrap();
        assert_eq!(state(&reopened), full);
        assert_eq!(
            reopened.put(owner, unseen_item, unseen_id, 0, &unseen_bytes),
            Err(StoreError::QuotaExceeded)
        );
        assert_eq!(state(&reopened), full);
        let reclaim_id = vector["reclaim_fixture_request_id"].as_str().unwrap();
        reopened
            .connection
            .execute(
                "DELETE FROM receipts WHERE owner=?1 AND request_id=?2",
                params![owner, reclaim_id],
            )
            .unwrap();
        let reclaimed_expected = &vector["reclaimed_state"];
        assert_eq!(
            state(&reopened),
            (
                reclaimed_expected["receipt_count"].as_u64().unwrap(),
                reclaimed_expected["item_count"].as_u64().unwrap(),
                reclaimed_expected["revision_count"].as_u64().unwrap(),
                reclaimed_expected["stored_payload_bytes"].as_u64().unwrap(),
            )
        );
        let after_reclaim = reopened
            .put(owner, unseen_item, unseen_id, 0, &unseen_bytes)
            .unwrap();
        assert_eq!(
            after_reclaim.revision,
            Some(
                vector["unseen_put"]["post_reclaim_revision"]
                    .as_u64()
                    .unwrap()
            )
        );
        let post_reclaim_expected = &vector["post_reclaim_state"];
        assert_eq!(
            state(&reopened),
            (
                post_reclaim_expected["receipt_count"].as_u64().unwrap(),
                post_reclaim_expected["item_count"].as_u64().unwrap(),
                post_reclaim_expected["revision_count"].as_u64().unwrap(),
                post_reclaim_expected["stored_payload_bytes"]
                    .as_u64()
                    .unwrap(),
            )
        );
        drop(reopened);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn sqlite_logical_byte_capacity_matches_shared_vector_and_replays_quota_after_reopen() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/ozmafs-byte-capacity-v1.json"
        ))
        .unwrap();
        let base = path("byte-capacity");
        private_dir(&base);
        let database = base.join("items.sqlite");
        let owner = vector["scope"]["owner"].as_str().unwrap();
        let decode = |hex: &str| {
            hex.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let mut store = SqliteItemStore::open(&database).unwrap();
        for commit in vector["commits"].as_array().unwrap() {
            let receipt = store
                .put_with_logical_limit(
                    owner,
                    vector["scope"]["item"].as_str().unwrap(),
                    commit["request_id"].as_str().unwrap(),
                    commit["expected_revision"].as_u64().unwrap(),
                    &decode(commit["payload_hex"].as_str().unwrap()),
                    vector["logical_byte_limit"].as_u64().unwrap(),
                )
                .unwrap();
            assert_eq!(receipt.revision, commit["revision"].as_u64());
        }
        let conflict = &vector["conflict_put"];
        assert_eq!(
            store.put_with_logical_limit(
                owner,
                vector["scope"]["item"].as_str().unwrap(),
                conflict["request_id"].as_str().unwrap(),
                conflict["expected_revision"].as_u64().unwrap(),
                &decode(conflict["payload_hex"].as_str().unwrap()),
                vector["logical_byte_limit"].as_u64().unwrap(),
            ),
            Err(StoreError::Conflict {
                current_revision: 2
            })
        );
        let overflow = &vector["overflow_put"];
        assert_eq!(
            store.put_with_logical_limit(
                owner,
                overflow["item"].as_str().unwrap(),
                overflow["request_id"].as_str().unwrap(),
                0,
                &decode(overflow["payload_hex"].as_str().unwrap()),
                vector["logical_byte_limit"].as_u64().unwrap()
            ),
            Err(StoreError::QuotaExceeded)
        );
        let state = |store: &SqliteItemStore| {
            let revision_count: u64 = store
                .connection
                .query_row("SELECT count(*) FROM revisions", [], |r| r.get(0))
                .unwrap();
            let revision_bytes: u64 = store
                .connection
                .query_row(
                    "SELECT COALESCE(sum(length(payload)),0) FROM revisions",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let receipt_count: u64 = store
                .connection
                .query_row("SELECT count(*) FROM receipts", [], |r| r.get(0))
                .unwrap();
            let receipt_bytes: u64 = store
                .connection
                .query_row(
                    "SELECT COALESCE(sum(payload_bytes),0) FROM receipts",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            (revision_count, revision_bytes, receipt_count, receipt_bytes)
        };
        assert_eq!(state(&store), (2, 6, 4, 9));
        drop(store);
        let mut reopened = SqliteItemStore::open(&database).unwrap();
        assert_eq!(
            reopened.put(
                owner,
                overflow["item"].as_str().unwrap(),
                overflow["request_id"].as_str().unwrap(),
                0,
                &decode(overflow["payload_hex"].as_str().unwrap())
            ),
            Err(StoreError::QuotaExceeded)
        );
        assert_eq!(state(&reopened), (2, 6, 4, 9));
        assert_eq!(
            reopened
                .lookup_receipt(owner, overflow["request_id"].as_str().unwrap())
                .unwrap()
                .outcome,
            ReceiptOutcome::QuotaExceeded
        );
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn sqlite_receipt_outcome_column_migrates_existing_committed_and_conflict_rows() {
        let base = path("receipt-outcome-migration");
        private_dir(&base);
        let database = base.join("items.sqlite");
        {
            let connection = Connection::open(&database).unwrap();
            connection
                .execute_batch(
                    "CREATE TABLE receipts (
                   owner TEXT NOT NULL, request_id TEXT NOT NULL, item TEXT NOT NULL,
                   expected_revision INTEGER NOT NULL, digest TEXT NOT NULL,
                   payload_bytes INTEGER NOT NULL, result_revision INTEGER,
                   current_revision INTEGER, PRIMARY KEY(owner,request_id));
                 INSERT INTO receipts VALUES('owner','old-commit','item',0,'hash',3,1,NULL);
                 INSERT INTO receipts VALUES('owner','old-conflict','item',0,'hash',2,NULL,1);",
                )
                .unwrap();
        }
        fs::set_permissions(&database, fs::Permissions::from_mode(0o600)).unwrap();
        let mut store = SqliteItemStore::open(&database).unwrap();
        assert_eq!(
            store.lookup_receipt("owner", "old-commit").unwrap().outcome,
            ReceiptOutcome::Committed
        );
        assert_eq!(
            store
                .lookup_receipt("owner", "old-conflict")
                .unwrap()
                .outcome,
            ReceiptOutcome::Conflict {
                current_revision: 1
            }
        );
        let receipt_bytes: u64 = store
            .connection
            .query_row(
                "SELECT COALESCE(sum(payload_bytes),0) FROM receipts",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(receipt_bytes, 5);
        drop(store);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn sqlite_file_entries_are_owner_scoped_revision_linked_and_replace_by_identity() {
        let base = path("file-entries");
        private_dir(&base);
        let database = base.join("items.sqlite");
        let mut store = SqliteItemStore::open(&database).unwrap();
        store
            .put("alice", "note", "note-v1", 0, b"alpha bytes")
            .unwrap();
        store
            .put("alice", "other", "other-v1", 0, b"bravo bytes")
            .unwrap();
        store.put("bob", "note", "bob-v1", 0, b"bob bytes").unwrap();

        let original = store
            .create_file_entry("alice", "/docs/note.txt", "note", false)
            .unwrap();
        let bob_entry = store
            .create_file_entry("bob", "/docs/note.txt", "note", false)
            .unwrap();
        assert_ne!(original.entry_id, bob_entry.entry_id);
        assert_eq!(
            store.lookup_file_entry("bob", "/docs/note.txt").unwrap(),
            bob_entry
        );
        assert_eq!(
            store.lookup_file_entry("alice", "/docs/note.txt").unwrap(),
            original
        );
        // Exercise the runtime contract over the same durable provider used
        // by item reads and writes, rather than only its internal methods.
        assert_eq!(
            FileEntryReadProvider::lookup(&mut store, "alice", "/docs/note.txt").unwrap(),
            original
        );
        assert_eq!(
            FileEntryReadProvider::lookup(&mut store, "bob", "/docs/note.txt").unwrap(),
            bob_entry
        );
        assert!(matches!(
            store.lookup_file_entry("bob", "/docs/missing.txt"),
            Err(StoreError::EntryNotFound)
        ));
        assert!(matches!(
            store.lookup_file_entry("bob", "/docs/../secret"),
            Err(StoreError::Invalid(_))
        ));

        let moved = store
            .move_file_entry("alice", "/docs/note.txt", "/archive/note.txt", false)
            .unwrap();
        assert_eq!(moved.entry_id, original.entry_id);
        assert_eq!(moved.item, "note");
        let displaced = store
            .create_file_entry("alice", "/archive/target.txt", "other", false)
            .unwrap();
        assert!(matches!(
            store.move_file_entry("alice", "/archive/note.txt", "/archive/target.txt", false,),
            Err(StoreError::EntryPathExists)
        ));
        let replaced = store
            .move_file_entry("alice", "/archive/note.txt", "/archive/target.txt", true)
            .unwrap();
        assert_eq!(replaced.entry_id, original.entry_id);
        assert!(matches!(
            store.lookup_file_entry("alice", "/archive/note.txt"),
            Err(StoreError::EntryNotFound)
        ));
        assert_eq!(
            store
                .lookup_file_entry("alice", "/archive/target.txt")
                .unwrap()
                .entry_id,
            original.entry_id
        );

        store
            .put(
                "alice",
                "note",
                "note-v2",
                original.item_revision,
                b"new bytes",
            )
            .unwrap();
        assert_eq!(
            store
                .lookup_file_entry("alice", "/archive/target.txt")
                .unwrap()
                .item_revision,
            4
        );
        assert_eq!(
            store
                .committed_feed("alice", 0, 16)
                .unwrap()
                .entries
                .last()
                .unwrap()
                .item,
            "note"
        );

        let first_page = store.file_entry_feed("alice", None, 1).unwrap();
        assert_eq!(first_page.entries[0].item_revision, original.item_revision);
        let stale_cursor = first_page.next.unwrap();
        store
            .create_file_entry("alice", "/new/path.txt", "note", false)
            .unwrap();
        assert!(matches!(
            store.file_entry_feed("alice", Some(&stale_cursor), 1),
            Err(StoreError::InvalidPosition)
        ));
        let bob_feed = store.file_entry_feed("bob", None, 8).unwrap();
        assert_eq!(bob_feed.watermark, 1);
        assert_eq!(bob_feed.entries.len(), 1);
        assert_eq!(bob_feed.entries[0].item, "note");
        let provider_feed = FileEntryReadProvider::feed(&mut store, "bob", None, 8).unwrap();
        assert_eq!(provider_feed, bob_feed);
        let provider_snapshot =
            FileEntryReadProvider::snapshot(&mut store, "bob", None, 8).unwrap();
        assert_eq!(provider_snapshot.entries, vec![bob_entry.clone()]);

        // The graph stores names and item references only; byte payloads stay
        // in immutable revisions and are never duplicated into entry rows.
        let columns = {
            let mut statement = store
                .connection
                .prepare("PRAGMA table_info(file_entries)")
                .unwrap();
            statement
                .query_map([], |row| row.get::<_, String>(1))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        assert!(!columns
            .iter()
            .any(|name| name == "payload" || name == "bytes"));
        drop(store);

        let reopened = SqliteItemStore::open(&database).unwrap();
        let replayed_feed = reopened.file_entry_feed("alice", None, 16).unwrap();
        assert_eq!(replayed_feed.watermark, 5);
        assert_eq!(replayed_feed.entries.len(), 5);
        assert_eq!(replayed_feed.entries[1].kind, FileEntryChangeKind::Moved);
        assert_eq!(
            replayed_feed.entries[3].replaced_entry_id,
            Some(displaced.entry_id)
        );
        assert_eq!(
            reopened
                .lookup_file_entry("alice", "/archive/target.txt")
                .unwrap()
                .item_revision,
            4
        );
        drop(reopened);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn file_entry_snapshot_matches_shared_vector_across_rust_stores_and_reopen() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/file-entry-snapshot-v1.json"
        ))
        .unwrap();
        assert_eq!(vector["vector_version"], 1);
        let owner = vector["scope"]["owner"].as_str().unwrap();
        let other_owner = vector["scope"]["other_owner"].as_str().unwrap();
        let limit = vector["page_limit"].as_u64().unwrap() as usize;
        let decode = |value: &serde_json::Value| {
            let hex = value.as_str().unwrap();
            hex.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let base = path("entry-snapshot-vector");
        private_dir(&base);
        let sqlite_path = base.join("items.sqlite");
        let local_path = base.join("local");
        let mut sqlite = SqliteItemStore::open(&sqlite_path).unwrap();
        let mut local = crate::ozmafs::LocalItemStore::open(&local_path).unwrap();

        for seed in vector["seeds"].as_array().unwrap() {
            let seed_owner = seed["owner"].as_str().unwrap();
            let item = seed["item"].as_str().unwrap();
            let payload = decode(&seed["payload_hex"]);
            sqlite
                .put(
                    seed_owner,
                    item,
                    seed["request_id"].as_str().unwrap(),
                    0,
                    &payload,
                )
                .unwrap();
            local
                .put(
                    seed_owner,
                    item,
                    seed["request_id"].as_str().unwrap(),
                    0,
                    &payload,
                )
                .unwrap();
            sqlite
                .create_file_entry(seed_owner, seed["path"].as_str().unwrap(), item, false)
                .unwrap();
            local
                .create_file_entry(seed_owner, seed["path"].as_str().unwrap(), item, false)
                .unwrap();
        }

        let project = |entries: &[FileEntry]| {
            entries
                .iter()
                .map(|entry| (entry.path.clone(), entry.item.clone(), entry.item_revision))
                .collect::<Vec<_>>()
        };
        let expected_alice = vector["expected"]["alice_pages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                (
                    entry["path"].as_str().unwrap().to_owned(),
                    entry["item"].as_str().unwrap().to_owned(),
                    entry["revision"].as_u64().unwrap(),
                )
            })
            .collect::<Vec<_>>();
        let sqlite_first = sqlite.file_entry_snapshot(owner, None, limit).unwrap();
        let local_first = local.file_entry_snapshot(owner, None, limit).unwrap();
        assert_eq!(project(&sqlite_first.entries), expected_alice[..1]);
        assert_eq!(project(&local_first.entries), expected_alice[..1]);
        assert_eq!(
            project(&sqlite_first.entries),
            project(&local_first.entries)
        );
        let sqlite_cursor = sqlite_first.next.clone().unwrap();
        let local_cursor = local_first.next.clone().unwrap();
        assert_eq!(
            project(
                &sqlite
                    .file_entry_snapshot(owner, Some(&sqlite_cursor), limit)
                    .unwrap()
                    .entries
            ),
            expected_alice[1..]
        );
        assert_eq!(
            project(
                &local
                    .file_entry_snapshot(owner, Some(&local_cursor), limit)
                    .unwrap()
                    .entries
            ),
            expected_alice[1..]
        );
        assert!(matches!(
            sqlite.file_entry_snapshot(other_owner, Some(&sqlite_cursor), limit),
            Err(StoreError::InvalidPosition)
        ));
        assert!(matches!(
            local.file_entry_snapshot(other_owner, Some(&local_cursor), limit),
            Err(StoreError::InvalidPosition)
        ));
        let expected_bob = vector["expected"]["bob_paths"]
            .as_array()
            .unwrap()
            .iter()
            .map(|path| path.as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        for (store, paths) in [
            (
                sqlite.file_entry_snapshot(other_owner, None, 8).unwrap(),
                expected_bob.clone(),
            ),
            (
                local.file_entry_snapshot(other_owner, None, 8).unwrap(),
                expected_bob,
            ),
        ] {
            assert_eq!(
                store
                    .entries
                    .iter()
                    .map(|entry| entry.path.clone())
                    .collect::<Vec<_>>(),
                paths
            );
        }

        drop(sqlite);
        drop(local);
        let mut sqlite = SqliteItemStore::open(&sqlite_path).unwrap();
        let mut local = crate::ozmafs::LocalItemStore::open(&local_path).unwrap();
        assert_eq!(
            project(
                &sqlite
                    .file_entry_snapshot(owner, Some(&sqlite_cursor), limit)
                    .unwrap()
                    .entries
            ),
            expected_alice[1..]
        );
        assert_eq!(
            project(
                &local
                    .file_entry_snapshot(owner, Some(&local_cursor), limit)
                    .unwrap()
                    .entries
            ),
            expected_alice[1..]
        );

        let update = &vector["update"];
        let update_payload = decode(&update["payload_hex"]);
        sqlite
            .put(
                update["owner"].as_str().unwrap(),
                update["item"].as_str().unwrap(),
                update["request_id"].as_str().unwrap(),
                update["expected_revision"].as_u64().unwrap(),
                &update_payload,
            )
            .unwrap();
        local
            .put(
                update["owner"].as_str().unwrap(),
                update["item"].as_str().unwrap(),
                update["request_id"].as_str().unwrap(),
                update["expected_revision"].as_u64().unwrap(),
                &update_payload,
            )
            .unwrap();
        assert!(matches!(
            sqlite.file_entry_snapshot(owner, Some(&sqlite_cursor), limit),
            Err(StoreError::InvalidPosition)
        ));
        assert!(matches!(
            local.file_entry_snapshot(owner, Some(&local_cursor), limit),
            Err(StoreError::InvalidPosition)
        ));
        assert_eq!(
            sqlite.file_entry_snapshot(owner, None, 8).unwrap().entries[1].item_revision,
            update["revision"].as_u64().unwrap()
        );
        assert_eq!(
            local.file_entry_snapshot(owner, None, 8).unwrap().entries[1].item_revision,
            update["revision"].as_u64().unwrap()
        );
        drop(sqlite);
        drop(local);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn file_entry_move_matches_shared_vector_across_rust_stores_and_reopen() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/file-entry-move-v1.json"
        ))
        .unwrap();
        assert_eq!(vector["vector_version"], 1);
        let owner = vector["scope"]["owner"].as_str().unwrap();
        let other_owner = vector["scope"]["other_owner"].as_str().unwrap();
        let decode = |hex: &str| {
            assert_eq!(hex.len() % 2, 0, "file-entry vector hex must be even");
            hex.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let base = path("file-entry-move-vector");
        private_dir(&base);
        let sqlite_path = base.join("items.sqlite");
        let local_path = base.join("local");
        let mut sqlite = SqliteItemStore::open(&sqlite_path).unwrap();
        let mut local = crate::ozmafs::LocalItemStore::open(&local_path).unwrap();
        for seed in vector["seeds"].as_array().unwrap() {
            let seed_owner = seed["owner"].as_str().unwrap();
            let item = seed["item"].as_str().unwrap();
            let payload = decode(seed["payload_hex"].as_str().unwrap());
            let request_id = format!("move-seed-{seed_owner}-{item}");
            sqlite
                .put(seed_owner, item, &request_id, 0, &payload)
                .unwrap();
            local
                .put(seed_owner, item, &request_id, 0, &payload)
                .unwrap();
            sqlite
                .create_file_entry(seed_owner, seed["path"].as_str().unwrap(), item, false)
                .unwrap();
            local
                .create_file_entry(seed_owner, seed["path"].as_str().unwrap(), item, false)
                .unwrap();
        }
        for operation in vector["operations"].as_array().unwrap() {
            assert_eq!(operation["kind"], "move");
            let operation_owner = operation["owner"].as_str().unwrap();
            let from = operation["from"].as_str().unwrap();
            let to = operation["to"].as_str().unwrap();
            let replace = operation["replace"].as_bool().unwrap();
            let local_result = local.move_file_entry(operation_owner, from, to, replace);
            let sqlite_result = sqlite.move_file_entry(operation_owner, from, to, replace);
            match operation["result"].as_str().unwrap() {
                "conflict" => {
                    assert!(matches!(local_result, Err(StoreError::EntryPathExists)));
                    assert!(matches!(sqlite_result, Err(StoreError::EntryPathExists)));
                }
                "not_found" => {
                    assert!(matches!(local_result, Err(StoreError::EntryNotFound)));
                    assert!(matches!(sqlite_result, Err(StoreError::EntryNotFound)));
                }
                "no_op" | "replaced" => {
                    assert_eq!(local_result.unwrap().path, to);
                    assert_eq!(sqlite_result.unwrap().path, to);
                }
                unknown => panic!("unknown move vector outcome {unknown}"),
            }
        }
        let project_entries = |entries: &[FileEntry]| {
            serde_json::Value::Array(
                entries
                    .iter()
                    .map(|entry| serde_json::json!({"path":entry.path,"item":entry.item}))
                    .collect::<Vec<_>>(),
            )
        };
        let project_changes = |entries: &[FileEntryChange]| {
            serde_json::Value::Array(
                entries
                    .iter()
                    .map(|entry| {
                        serde_json::json!({
                            "kind":serde_json::to_value(entry.kind).unwrap(),
                            "old_path":entry.old_path,
                            "path":entry.path,
                            "item":entry.item,
                            "replaced":entry.replaced_entry_id.is_some()
                        })
                    })
                    .collect::<Vec<_>>(),
            )
        };
        for entries in [
            sqlite.file_entry_snapshot(owner, None, 8).unwrap().entries,
            local.file_entry_snapshot(owner, None, 8).unwrap().entries,
        ] {
            assert_eq!(
                project_entries(&entries),
                vector["expected"]["alice_entries"]
            );
        }
        for entries in [
            sqlite
                .file_entry_snapshot(other_owner, None, 8)
                .unwrap()
                .entries,
            local
                .file_entry_snapshot(other_owner, None, 8)
                .unwrap()
                .entries,
        ] {
            assert_eq!(project_entries(&entries), vector["expected"]["bob_entries"]);
        }
        let sqlite_changes = sqlite.file_entry_feed(owner, None, 8).unwrap();
        let local_changes = local.file_entry_feed(owner, None, 8).unwrap();
        assert_eq!(
            project_changes(&sqlite_changes.entries),
            vector["expected"]["alice_changes"]
        );
        assert_eq!(
            project_changes(&local_changes.entries),
            vector["expected"]["alice_changes"]
        );
        drop(sqlite);
        drop(local);
        let mut sqlite = SqliteItemStore::open(&sqlite_path).unwrap();
        let local = crate::ozmafs::LocalItemStore::open(&local_path).unwrap();
        assert_eq!(
            project_entries(&sqlite.file_entry_snapshot(owner, None, 8).unwrap().entries),
            vector["expected"]["alice_entries"]
        );
        assert_eq!(
            project_entries(&local.file_entry_snapshot(owner, None, 8).unwrap().entries),
            vector["expected"]["alice_entries"]
        );
        assert_eq!(
            project_entries(
                &sqlite
                    .file_entry_snapshot(other_owner, None, 8)
                    .unwrap()
                    .entries
            ),
            vector["expected"]["bob_entries"]
        );
        assert_eq!(
            project_entries(
                &local
                    .file_entry_snapshot(other_owner, None, 8)
                    .unwrap()
                    .entries
            ),
            vector["expected"]["bob_entries"]
        );
        assert_eq!(
            project_changes(&sqlite.file_entry_feed(owner, None, 8).unwrap().entries),
            vector["expected"]["alice_changes"]
        );
        assert_eq!(
            project_changes(&local.file_entry_feed(owner, None, 8).unwrap().entries),
            vector["expected"]["alice_changes"]
        );
        drop(sqlite);
        drop(local);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn sqlite_file_entry_request_receipts_replay_exact_response_and_conflict_on_reuse() {
        let base = path("entry-request-receipts");
        private_dir(&base);
        let database = base.join("items.sqlite");
        let mut store = SqliteItemStore::open(&database).unwrap();
        store.put("owner", "item", "put-1", 0, b"one").unwrap();
        let created = store
            .create_file_entry_with_request("owner", "entry-create-1", "/a", "item", false)
            .unwrap();
        let moved = store
            .move_file_entry_with_request("owner", "entry-move-1", "/a", "/b", false)
            .unwrap();
        store.put("owner", "item", "put-2", 1, b"two").unwrap();
        assert_eq!(
            store.create_file_entry_with_request("owner", "entry-create-1", "/a", "item", false),
            Ok(created.clone())
        );
        assert_eq!(
            store.create_file_entry_with_request(
                "owner",
                "entry-create-1",
                "/other",
                "item",
                false
            ),
            Err(StoreError::RequestIdConflict)
        );
        drop(store);
        let mut reopened = SqliteItemStore::open(&database).unwrap();
        assert_eq!(
            reopened.create_file_entry_with_request("owner", "entry-create-1", "/a", "item", false),
            Ok(created)
        );
        assert_eq!(
            reopened.move_file_entry_with_request("owner", "entry-move-1", "/a", "/b", false),
            Ok(moved)
        );
        assert_eq!(
            reopened.move_file_entry_with_request("owner", "entry-move-1", "/a", "/c", false),
            Err(StoreError::RequestIdConflict)
        );
        assert_eq!(
            reopened
                .file_entry_feed("owner", None, 8)
                .unwrap()
                .entries
                .len(),
            2
        );
        drop(reopened);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn file_entry_mutation_receipts_match_shared_vector_across_rust_stores() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/file-entry-mutation-v1.json"
        ))
        .unwrap();
        assert_eq!(vector["vector_version"], 1);
        let owner = vector["scope"]["owner"].as_str().unwrap();
        let other_owner = vector["scope"]["other_owner"].as_str().unwrap();

        let local_root = path("mutation-local");
        let sqlite_root = path("mutation-sqlite");
        for mut store in [
            FileEntryMutationVectorStore::local(local_root.clone()),
            FileEntryMutationVectorStore::sqlite(sqlite_root.join("items.sqlite")),
        ] {
            for seed in vector["seeds"].as_array().unwrap() {
                let owner = seed["owner"].as_str().unwrap();
                let item = seed["item"].as_str().unwrap();
                let payload = seed["payload_hex"].as_str().unwrap();
                assert_eq!(payload.len() % 2, 0);
                let payload = payload
                    .as_bytes()
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                    .collect::<Vec<_>>();
                assert_eq!(
                    store.seed(owner, item, seed["entry_path"].as_str().unwrap(), &payload),
                    seed["revision"].as_u64().unwrap()
                );
            }

            let mut responses = BTreeMap::<(String, String), FileEntry>::new();
            for operation in vector["operations"].as_array().unwrap() {
                if operation["reopen_before"] == true {
                    store.reopen();
                }
                let key = (
                    operation["owner"].as_str().unwrap().to_owned(),
                    operation["request_id"].as_str().unwrap().to_owned(),
                );
                let outcome = operation["outcome"].as_str().unwrap();
                let result = store.apply(operation);
                if outcome == "conflict" {
                    assert_eq!(result, Err(StoreError::RequestIdConflict));
                } else {
                    let response = result.unwrap();
                    if outcome == "replay" {
                        let committed = responses.get(&key).expect("replay has a prior effect");
                        assert_eq!(
                            serde_json::to_vec(&response).unwrap(),
                            serde_json::to_vec(committed).unwrap(),
                            "replay must return the exact original response"
                        );
                    } else {
                        assert!(matches!(outcome, "created" | "moved" | "no_op"));
                        assert!(responses.insert(key, response).is_none());
                    }
                }
            }

            assert_eq!(store.entries(owner), vector["expected"]["alice_entries"]);
            assert_eq!(
                store.entries(other_owner),
                vector["expected"]["bob_entries"]
            );
            assert_eq!(store.changes(owner), vector["expected"]["alice_changes"]);
            assert_eq!(
                store.changes(other_owner),
                vector["expected"]["bob_changes"]
            );
        }
        fs::remove_dir_all(local_root).unwrap();
        fs::remove_dir_all(sqlite_root).unwrap();
    }

    #[test]
    fn sqlite_file_entry_change_capacity_matches_shared_vector_without_partial_state() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/file-entry-change-capacity-v1.json"
        ))
        .unwrap();
        let base = path("file-entry-change-capacity-vector");
        private_dir(&base);
        let database = base.join("items.sqlite");
        let mut store = SqliteItemStore::open(&database).unwrap();
        store.file_entry_change_owner_limit = vector["per_owner_change_capacity"].as_u64().unwrap();
        store.file_entry_change_global_limit = vector["global_change_capacity"].as_u64().unwrap();
        let decode = |hex: &str| {
            hex.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        for item in vector["items"].as_array().unwrap() {
            let owner = item["owner"].as_str().unwrap();
            let key = item["item"].as_str().unwrap();
            store
                .put(
                    owner,
                    key,
                    &format!("seed-{owner}"),
                    0,
                    &decode(item["payload_hex"].as_str().unwrap()),
                )
                .unwrap();
        }
        for entry in vector["accepted_entries"].as_array().unwrap() {
            store
                .create_file_entry(
                    entry["owner"].as_str().unwrap(),
                    entry["path"].as_str().unwrap(),
                    entry["item"].as_str().unwrap(),
                    false,
                )
                .unwrap();
        }
        let state = |store: &SqliteItemStore| {
            let revisions = {
                let mut q = store.connection.prepare("SELECT revision,owner,item,digest,hex(payload) FROM revisions ORDER BY revision").unwrap();
                q.query_map([], |r| {
                    Ok((
                        r.get::<_, u64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
            };
            let heads = {
                let mut q = store
                    .connection
                    .prepare("SELECT owner,item,revision FROM heads ORDER BY owner,item")
                    .unwrap();
                q.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, u64>(2)?,
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
            };
            let receipts = {
                let mut q = store.connection.prepare("SELECT owner,request_id,item,expected_revision,digest,payload_bytes,result_revision,current_revision,outcome FROM receipts ORDER BY owner,request_id").unwrap();
                q.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, u64>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, u64>(5)?,
                        r.get::<_, Option<u64>>(6)?,
                        r.get::<_, Option<u64>>(7)?,
                        r.get::<_, String>(8)?,
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
            };
            let entries = {
                let mut q = store
                    .connection
                    .prepare(
                        "SELECT entry_id,owner,path,item FROM file_entries ORDER BY owner,path",
                    )
                    .unwrap();
                q.query_map([], |r| {
                    Ok((
                        r.get::<_, u64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
            };
            let changes = {
                let mut q = store.connection.prepare("SELECT owner,sequence,kind,entry_id,old_path,path,item,item_revision,replaced_entry_id FROM file_entry_changes ORDER BY owner,sequence").unwrap();
                q.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, u64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, u64>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, u64>(7)?,
                        r.get::<_, Option<u64>>(8)?,
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
            };
            serde_json::json!({"revisions":revisions,"heads":heads,"receipts":receipts,"entries":entries,"changes":changes})
        };
        let before_owner_denial = state(&store);
        assert_eq!(before_owner_denial["entries"].as_array().unwrap().len(), 4);
        let denial = &vector["owner_capacity_denial"];
        assert_eq!(
            store.create_file_entry(
                denial["owner"].as_str().unwrap(),
                denial["path"].as_str().unwrap(),
                denial["item"].as_str().unwrap(),
                false
            ),
            Err(StoreError::QuotaExceeded)
        );
        assert_eq!(state(&store), before_owner_denial);
        let fill = &vector["global_fill_entry"];
        store
            .create_file_entry(
                fill["owner"].as_str().unwrap(),
                fill["path"].as_str().unwrap(),
                fill["item"].as_str().unwrap(),
                false,
            )
            .unwrap();
        let before_global_denial = state(&store);
        for item in vector["items"].as_array().unwrap() {
            assert_eq!(
                store
                    .get(
                        item["owner"].as_str().unwrap(),
                        item["item"].as_str().unwrap(),
                        None
                    )
                    .unwrap()
                    .bytes,
                decode(item["payload_hex"].as_str().unwrap())
            );
        }
        let denial = &vector["global_capacity_denial"];
        assert_eq!(
            store.create_file_entry(
                denial["owner"].as_str().unwrap(),
                denial["path"].as_str().unwrap(),
                denial["item"].as_str().unwrap(),
                false
            ),
            Err(StoreError::QuotaExceeded)
        );
        assert_eq!(state(&store), before_global_denial);
        for owner in ["change-owner-a", "change-owner-b"] {
            let feed = store.file_entry_feed(owner, None, 8).unwrap();
            let paths: Vec<_> = feed
                .entries
                .iter()
                .map(|entry| entry.path.as_str())
                .collect();
            let sequences: Vec<_> = feed.entries.iter().map(|entry| entry.sequence).collect();
            let suffix = if owner == "change-owner-a" { "a" } else { "b" };
            assert_eq!(
                paths,
                vector["final_state"][format!("owner_{suffix}_paths")]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|path| path.as_str().unwrap())
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                sequences,
                vector["final_state"][format!("owner_{suffix}_sequences")]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|sequence| sequence.as_u64().unwrap())
                    .collect::<Vec<_>>()
            );
        }
        drop(store);
        let reopened = SqliteItemStore::open(&database).unwrap();
        assert_eq!(state(&reopened), before_global_denial);
        assert_eq!(
            reopened
                .file_entry_feed("change-owner-a", None, 8)
                .unwrap()
                .entries
                .len(),
            3
        );
        assert_eq!(
            reopened
                .file_entry_feed("change-owner-b", None, 8)
                .unwrap()
                .entries
                .len(),
            2
        );
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn sqlite_file_entry_capacity_matches_shared_vector_without_partial_state() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/file-entry-capacity-v1.json"
        ))
        .unwrap();
        let base = path("file-entry-change-capacity-vector");
        private_dir(&base);
        let database = base.join("items.sqlite");
        let mut store = SqliteItemStore::open(&database).unwrap();
        store.file_entry_owner_limit = vector["per_owner_entry_capacity"].as_u64().unwrap();
        store.file_entry_global_limit = vector["global_entry_capacity"].as_u64().unwrap();
        store.file_entry_change_owner_limit = vector["per_owner_change_capacity"].as_u64().unwrap();
        store.file_entry_change_global_limit = vector["global_change_capacity"].as_u64().unwrap();
        let decode = |hex: &str| {
            hex.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        for item in vector["items"].as_array().unwrap() {
            let owner = item["owner"].as_str().unwrap();
            let key = item["item"].as_str().unwrap();
            store
                .put(
                    owner,
                    key,
                    &format!("seed-{owner}"),
                    0,
                    &decode(item["payload_hex"].as_str().unwrap()),
                )
                .unwrap();
        }
        for entry in vector["accepted_entries"].as_array().unwrap() {
            store
                .create_file_entry(
                    entry["owner"].as_str().unwrap(),
                    entry["path"].as_str().unwrap(),
                    entry["item"].as_str().unwrap(),
                    false,
                )
                .unwrap();
        }
        let state = |store: &SqliteItemStore| {
            let revisions = {
                let mut q = store.connection.prepare("SELECT revision,owner,item,digest,hex(payload) FROM revisions ORDER BY revision").unwrap();
                q.query_map([], |r| {
                    Ok((
                        r.get::<_, u64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
            };
            let heads = {
                let mut q = store
                    .connection
                    .prepare("SELECT owner,item,revision FROM heads ORDER BY owner,item")
                    .unwrap();
                q.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, u64>(2)?,
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
            };
            let receipts = {
                let mut q = store.connection.prepare("SELECT owner,request_id,item,expected_revision,digest,payload_bytes,result_revision,current_revision,outcome FROM receipts ORDER BY owner,request_id").unwrap();
                q.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, u64>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, u64>(5)?,
                        r.get::<_, Option<u64>>(6)?,
                        r.get::<_, Option<u64>>(7)?,
                        r.get::<_, String>(8)?,
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
            };
            let entries = {
                let mut q = store
                    .connection
                    .prepare(
                        "SELECT entry_id,owner,path,item FROM file_entries ORDER BY owner,path",
                    )
                    .unwrap();
                q.query_map([], |r| {
                    Ok((
                        r.get::<_, u64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
            };
            let changes = {
                let mut q = store.connection.prepare("SELECT owner,sequence,kind,entry_id,old_path,path,item,item_revision,replaced_entry_id FROM file_entry_changes ORDER BY owner,sequence").unwrap();
                q.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, u64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, u64>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, u64>(7)?,
                        r.get::<_, Option<u64>>(8)?,
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
            };
            serde_json::json!({"revisions":revisions,"heads":heads,"receipts":receipts,"entries":entries,"changes":changes})
        };
        let before_owner_denial = state(&store);
        assert_eq!(before_owner_denial["entries"].as_array().unwrap().len(), 4);
        let denial = &vector["owner_capacity_denial"];
        assert_eq!(
            store.create_file_entry(
                denial["owner"].as_str().unwrap(),
                denial["path"].as_str().unwrap(),
                denial["item"].as_str().unwrap(),
                false
            ),
            Err(StoreError::QuotaExceeded)
        );
        assert_eq!(state(&store), before_owner_denial);
        let fill = &vector["global_fill_entry"];
        store
            .create_file_entry(
                fill["owner"].as_str().unwrap(),
                fill["path"].as_str().unwrap(),
                fill["item"].as_str().unwrap(),
                false,
            )
            .unwrap();
        let before_global_denial = state(&store);
        for item in vector["items"].as_array().unwrap() {
            assert_eq!(
                store
                    .get(
                        item["owner"].as_str().unwrap(),
                        item["item"].as_str().unwrap(),
                        None
                    )
                    .unwrap()
                    .bytes,
                decode(item["payload_hex"].as_str().unwrap())
            );
        }
        let denial = &vector["global_capacity_denial"];
        assert_eq!(
            store.create_file_entry(
                denial["owner"].as_str().unwrap(),
                denial["path"].as_str().unwrap(),
                denial["item"].as_str().unwrap(),
                false
            ),
            Err(StoreError::QuotaExceeded)
        );
        assert_eq!(state(&store), before_global_denial);
        for owner in ["entry-owner-a", "entry-owner-b"] {
            let feed = store.file_entry_feed(owner, None, 8).unwrap();
            let paths: Vec<_> = feed
                .entries
                .iter()
                .map(|entry| entry.path.as_str())
                .collect();
            let sequences: Vec<_> = feed.entries.iter().map(|entry| entry.sequence).collect();
            let suffix = if owner == "entry-owner-a" { "a" } else { "b" };
            assert_eq!(
                paths,
                vector["final_state"][format!("owner_{suffix}_paths")]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|path| path.as_str().unwrap())
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                sequences,
                vector["final_state"][format!("owner_{suffix}_sequences")]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|sequence| sequence.as_u64().unwrap())
                    .collect::<Vec<_>>()
            );
        }
        drop(store);
        let reopened = SqliteItemStore::open(&database).unwrap();
        assert_eq!(state(&reopened), before_global_denial);
        assert_eq!(
            reopened
                .file_entry_feed("entry-owner-a", None, 8)
                .unwrap()
                .entries
                .len(),
            3
        );
        assert_eq!(
            reopened
                .file_entry_feed("entry-owner-b", None, 8)
                .unwrap()
                .entries
                .len(),
            2
        );
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn file_entry_feed_matches_shared_vector_across_rust_stores_and_reopen() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/file-entry-feed-v1.json"
        ))
        .unwrap();
        assert_eq!(vector["vector_version"], 1);
        let owner = vector["scope"]["owner"].as_str().unwrap();
        let other_owner = vector["scope"]["other_owner"].as_str().unwrap();
        let limit = vector["page_limit"].as_u64().unwrap() as usize;
        let decode = |value: &serde_json::Value| {
            let hex = value.as_str().unwrap();
            assert_eq!(hex.len() % 2, 0, "feed vector hex must have complete bytes");
            hex.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let project = |entries: &[FileEntryChange]| {
            entries
                .iter()
                .map(|entry| {
                    serde_json::json!({
                        "sequence":entry.sequence,
                        "kind":serde_json::to_value(entry.kind).unwrap(),
                        "old_path":entry.old_path,
                        "path":entry.path,
                        "item":entry.item,
                        "item_revision":entry.item_revision,
                        "replaced":entry.replaced_entry_id.is_some()
                    })
                })
                .collect::<Vec<_>>()
        };
        let expected_alice = vector["expected"]["alice_changes"]
            .as_array()
            .unwrap()
            .clone();
        let expected_bob = vector["expected"]["bob_changes"]
            .as_array()
            .unwrap()
            .clone();
        let base = path("file-entry-feed-vector");
        private_dir(&base);
        let sqlite_path = base.join("items.sqlite");
        let local_path = base.join("local");
        let mut sqlite = SqliteItemStore::open(&sqlite_path).unwrap();
        let mut local = crate::ozmafs::LocalItemStore::open(&local_path).unwrap();

        for seed in vector["seeds"].as_array().unwrap() {
            let seed_owner = seed["owner"].as_str().unwrap();
            let item = seed["item"].as_str().unwrap();
            let payload = decode(&seed["payload_hex"]);
            sqlite
                .put(
                    seed_owner,
                    item,
                    seed["request_id"].as_str().unwrap(),
                    0,
                    &payload,
                )
                .unwrap();
            local
                .put(
                    seed_owner,
                    item,
                    seed["request_id"].as_str().unwrap(),
                    0,
                    &payload,
                )
                .unwrap();
            sqlite
                .create_file_entry(seed_owner, seed["path"].as_str().unwrap(), item, false)
                .unwrap();
            local
                .create_file_entry(seed_owner, seed["path"].as_str().unwrap(), item, false)
                .unwrap();
        }

        let sqlite_first = sqlite.file_entry_feed(owner, None, limit).unwrap();
        let local_first = local.file_entry_feed(owner, None, limit).unwrap();
        assert_eq!(
            sqlite_first.watermark,
            vector["expected"]["alice_watermark"]
        );
        assert_eq!(local_first.watermark, vector["expected"]["alice_watermark"]);
        assert_eq!(project(&sqlite_first.entries), expected_alice[..1]);
        assert_eq!(project(&local_first.entries), expected_alice[..1]);
        let sqlite_cursor = sqlite_first.next.clone().unwrap();
        let local_cursor = local_first.next.clone().unwrap();
        assert!(matches!(
            sqlite.file_entry_feed(other_owner, Some(&sqlite_cursor), limit),
            Err(StoreError::InvalidPosition)
        ));
        assert!(matches!(
            local.file_entry_feed(other_owner, Some(&local_cursor), limit),
            Err(StoreError::InvalidPosition)
        ));
        let sqlite_bob = sqlite.file_entry_feed(other_owner, None, 8).unwrap();
        let local_bob = local.file_entry_feed(other_owner, None, 8).unwrap();
        assert_eq!(sqlite_bob.watermark, vector["expected"]["bob_watermark"]);
        assert_eq!(local_bob.watermark, vector["expected"]["bob_watermark"]);
        assert_eq!(project(&sqlite_bob.entries), expected_bob);
        assert_eq!(project(&local_bob.entries), expected_bob);
        drop(sqlite);
        drop(local);

        let mut sqlite = SqliteItemStore::open(&sqlite_path).unwrap();
        let mut local = crate::ozmafs::LocalItemStore::open(&local_path).unwrap();
        let sqlite_second = sqlite
            .file_entry_feed(owner, Some(&sqlite_cursor), limit)
            .unwrap();
        let local_second = local
            .file_entry_feed(owner, Some(&local_cursor), limit)
            .unwrap();
        assert_eq!(project(&sqlite_second.entries), expected_alice[1..]);
        assert_eq!(project(&local_second.entries), expected_alice[1..]);
        assert!(sqlite_second.next.is_none());
        assert!(local_second.next.is_none());

        let mutation = &vector["graph_mutation"];
        sqlite
            .create_file_entry(
                mutation["owner"].as_str().unwrap(),
                mutation["path"].as_str().unwrap(),
                mutation["item"].as_str().unwrap(),
                false,
            )
            .unwrap();
        local
            .create_file_entry(
                mutation["owner"].as_str().unwrap(),
                mutation["path"].as_str().unwrap(),
                mutation["item"].as_str().unwrap(),
                false,
            )
            .unwrap();
        assert!(matches!(
            sqlite.file_entry_feed(owner, Some(&sqlite_cursor), limit),
            Err(StoreError::InvalidPosition)
        ));
        assert!(matches!(
            local.file_entry_feed(owner, Some(&local_cursor), limit),
            Err(StoreError::InvalidPosition)
        ));
        drop(sqlite);
        drop(local);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn sqlite_provider_bounds_inputs_and_scopes_receipts() {
        let base = path("bounds");
        private_dir(&base);
        let mut store = SqliteItemStore::open(base.join("items.sqlite")).unwrap();
        assert!(matches!(
            store.put("owner", "item", "bad id", 0, b"x"),
            Err(StoreError::Invalid(_))
        ));
        assert!(matches!(
            store.put("owner", "item", "large", 0, &vec![0; MAX_ITEM_BYTES + 1]),
            Err(StoreError::Invalid(_))
        ));
        assert!(store.lookup_receipt("other", "missing").is_none());
        drop(store);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn sqlite_snapshot_and_feed_match_local_with_owner_scoped_sequences_and_reopen() {
        let base = path("views");
        private_dir(&base);
        let database = base.join("items.sqlite");
        let mut sql = SqliteItemStore::open(&database).unwrap();
        let mut local = crate::ozmafs::LocalItemStore::open(base.join("local")).unwrap();

        for (owner, item, request_id, expected, bytes) in [
            ("alice", "z", "alice-z-1", 0, b"z1".as_slice()),
            ("bob", "secret", "bob-1", 0, b"hidden".as_slice()),
            ("alice", "a", "alice-a-1", 0, b"a1".as_slice()),
            ("alice", "z", "alice-z-2", 1, b"z2".as_slice()),
        ] {
            sql.put(owner, item, request_id, expected, bytes).unwrap();
            local.put(owner, item, request_id, expected, bytes).unwrap();
        }

        let first = sql.snapshot("alice", None, 1).unwrap();
        assert_eq!(first, local.snapshot("alice", None, 1).unwrap());
        assert_eq!(first.sequence, 3); // Bob's commit does not leak as a gap.
        assert_eq!(first.entries[0].item, "a");
        let cursor = first.next.clone().unwrap();
        assert_eq!(cursor.owner, "alice");

        // A later commit cannot change the snapshot anchored by the cursor.
        sql.put("alice", "0new", "alice-later", 0, b"later")
            .unwrap();
        local
            .put("alice", "0new", "alice-later", 0, b"later")
            .unwrap();
        let second = sql.snapshot("alice", Some(&cursor), 1).unwrap();
        assert_eq!(second, local.snapshot("alice", Some(&cursor), 1).unwrap());
        assert_eq!(second.sequence, 3);
        assert_eq!(second.entries[0].item, "z");
        assert!(second.next.is_none());

        let first_feed = sql.committed_feed("alice", 0, 2).unwrap();
        assert_eq!(first_feed, local.committed_feed("alice", 0, 2).unwrap());
        assert_eq!(first_feed.entries[0].sequence, 1);
        assert_eq!(first_feed.entries[0].revision, 1);
        assert_eq!(first_feed.entries[1].sequence, 2);
        assert!(first_feed.has_more);
        assert_eq!(sql.snapshot("bob", None, 1).unwrap().sequence, 1);
        assert!(matches!(
            sql.snapshot("bob", Some(&cursor), 1),
            Err(StoreError::Invalid(_))
        ));

        drop(sql);
        let reopened = SqliteItemStore::open(&database).unwrap();
        let resumed = reopened
            .committed_feed("alice", first_feed.next_sequence, 2)
            .unwrap();
        assert_eq!(
            resumed,
            local
                .committed_feed("alice", first_feed.next_sequence, 2)
                .unwrap()
        );
        assert_eq!(resumed.entries[0].sequence, 3);
        assert_eq!(resumed.entries[0].item, "z");
        assert_eq!(resumed.entries[1].sequence, 4);
        assert_eq!(resumed.entries[1].item, "0new");
        assert!(!resumed.has_more);
        assert!(matches!(
            reopened.committed_feed("alice", 99, 1),
            Err(StoreError::Invalid(_))
        ));

        drop(reopened);
        drop(local);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn sqlite_open_rejects_public_or_symlinked_database_paths() {
        use std::os::unix::fs::symlink;

        let base = path("path-security");
        private_dir(&base);

        let public_parent = base.join("public-parent");
        fs::create_dir(&public_parent).unwrap();
        fs::set_permissions(&public_parent, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            SqliteItemStore::open(public_parent.join("items.sqlite")),
            Err(StoreError::Invalid(_))
        ));

        let real_parent = base.join("real-parent");
        private_dir(&real_parent);
        let linked_parent = base.join("linked-parent");
        symlink(&real_parent, &linked_parent).unwrap();
        assert!(matches!(
            SqliteItemStore::open(linked_parent.join("items.sqlite")),
            Err(StoreError::Invalid(_))
        ));

        let exposed = base.join("exposed.sqlite");
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&exposed)
            .unwrap();
        file.set_permissions(fs::Permissions::from_mode(0o640))
            .unwrap();
        drop(file);
        assert!(matches!(
            SqliteItemStore::open(&exposed),
            Err(StoreError::Invalid(_))
        ));

        let target = base.join("target.sqlite");
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&target)
            .unwrap();
        drop(file);
        let linked_database = base.join("linked.sqlite");
        symlink(&target, &linked_database).unwrap();
        assert!(matches!(
            SqliteItemStore::open(&linked_database),
            Err(StoreError::Invalid(_))
        ));

        let sidecar_target = base.join("sidecar-target");
        fs::write(&sidecar_target, b"not a database").unwrap();
        fs::set_permissions(&sidecar_target, fs::Permissions::from_mode(0o600)).unwrap();
        let sidecar_database = base.join("sidecar.sqlite");
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&sidecar_database)
            .unwrap();
        drop(file);
        symlink(&sidecar_target, base.join("sidecar.sqlite-wal")).unwrap();
        assert!(matches!(
            SqliteItemStore::open(&sidecar_database),
            Err(StoreError::Invalid(_))
        ));

        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn sqlite_database_and_wal_sidecars_remain_private() {
        let base = path("file-modes");
        private_dir(&base);
        let database = base.join("items.sqlite");
        let mut store = SqliteItemStore::open(&database).unwrap();
        store.put("owner", "item", "write", 0, b"private").unwrap();

        let db_metadata = fs::symlink_metadata(&database).unwrap();
        assert_eq!(db_metadata.mode() & 0o777, 0o600);
        assert_eq!(db_metadata.uid(), unsafe { libc::geteuid() });
        assert_eq!(fs::symlink_metadata(&base).unwrap().mode() & 0o777, 0o700);
        let wal = PathBuf::from(format!("{}-wal", database.display()));
        assert!(
            wal.exists(),
            "WAL should remain while its connection is open"
        );
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = database.as_os_str().to_os_string();
            sidecar.push(suffix);
            let sidecar = PathBuf::from(sidecar);
            if let Ok(metadata) = fs::symlink_metadata(sidecar) {
                assert!(metadata.is_file());
                assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
                assert_eq!(metadata.mode() & 0o077, 0);
            }
        }
        drop(store);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn sqlite_leases_pin_follow_observe_replay_and_scope_identity() {
        let base = path("leases");
        private_dir(&base);
        let database = base.join("items.sqlite");
        let mut store = SqliteItemStore::open(&database).unwrap();
        store.put("alice", "note", "seed", 0, b"one").unwrap();
        let mut leases = SqliteOpenLeaseManager::new(8).unwrap();
        let (pinned, initial) = leases
            .acquire(
                &mut store,
                OpenLeaseRequest {
                    caller: "app-one",
                    owner: "alice",
                    item: "note",
                    mode: OpenMode::Pinned,
                    now_ms: 0,
                    ttl_ms: 100,
                },
            )
            .unwrap();
        assert_eq!(initial.bytes, b"one");
        let (following, _) = leases
            .acquire(
                &mut store,
                OpenLeaseRequest {
                    caller: "app-one",
                    owner: "alice",
                    item: "note",
                    mode: OpenMode::Following,
                    now_ms: 0,
                    ttl_ms: 100,
                },
            )
            .unwrap();

        store
            .put("bob", "private", "bob-one", 0, b"secret")
            .unwrap();
        store.put("alice", "note", "second", 1, b"two").unwrap();
        store.put("alice", "note", "third", 3, b"three").unwrap();
        assert_eq!(
            leases
                .read(&mut store, &pinned, "app-one", "alice", 1)
                .unwrap()
                .bytes,
            b"one"
        );
        assert!(matches!(
            leases.read(&mut store, &following, "other-app", "alice", 1),
            Err(StoreError::LeaseDenied)
        ));
        assert!(matches!(
            leases.read(&mut store, &following, "app-one", "bob", 1),
            Err(StoreError::LeaseDenied)
        ));

        fn observe_request<'a>(request_id: &'a str, limit: usize) -> ObserveLeaseRequest<'a> {
            ObserveLeaseRequest {
                caller: "app-one",
                owner: "alice",
                now_ms: 2,
                request_id,
                limit,
            }
        }
        let first = leases
            .observe_with_receipt(&mut store, &following, observe_request("observe-1", 1))
            .unwrap();
        assert_eq!(first.changes.len(), 1);
        assert_eq!(first.changes[0].revision, 3);
        assert!(first.has_more);
        store
            .put("bob", "private-two", "bob-two", 0, b"hidden again")
            .unwrap();
        assert_eq!(
            leases
                .observe_with_receipt(&mut store, &following, observe_request("observe-1", 1))
                .unwrap(),
            first
        );
        assert!(matches!(
            leases.observe_with_receipt(&mut store, &following, observe_request("observe-1", 2),),
            Err(StoreError::RequestIdConflict)
        ));
        assert_eq!(
            leases
                .read(&mut store, &following, "app-one", "alice", 2)
                .unwrap()
                .bytes,
            b"two"
        );
        let second = leases
            .observe_with_receipt(&mut store, &following, observe_request("observe-2", 1))
            .unwrap();
        assert_eq!(second.changes[0].revision, 4);
        assert!(!second.has_more);
        assert_eq!(second.position, 5); // Unrelated owner's commit advances watermark only.
        assert_eq!(
            leases
                .read(&mut store, &following, "app-one", "alice", 2)
                .unwrap()
                .bytes,
            b"three"
        );

        leases
            .release(&store, &following, "app-one", "alice", 3)
            .unwrap();
        assert_eq!(leases.active_lease_count(), 1);
        assert!(matches!(
            leases.read(&mut store, &following, "app-one", "alice", 3),
            Err(StoreError::HandleClosed)
        ));
        drop(leases);
        drop(store);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn sqlite_leases_renew_expire_revoke_and_invalidate_after_reopen() {
        let base = path("lease-lifecycle");
        private_dir(&base);
        let database = base.join("items.sqlite");
        let mut store = SqliteItemStore::open(&database).unwrap();
        store.put("alice", "note", "seed", 0, b"one").unwrap();
        let mut leases = SqliteOpenLeaseManager::new(8).unwrap();
        let (renewed, _) = leases
            .acquire(
                &mut store,
                OpenLeaseRequest {
                    caller: "app-renew",
                    owner: "alice",
                    item: "note",
                    mode: OpenMode::Pinned,
                    now_ms: 0,
                    ttl_ms: 10,
                },
            )
            .unwrap();
        assert_eq!(
            leases
                .renew(&store, &renewed, "app-renew", "alice", 5, 20)
                .unwrap(),
            25
        );
        assert_eq!(
            leases
                .read(&mut store, &renewed, "app-renew", "alice", 24)
                .unwrap()
                .bytes,
            b"one"
        );
        assert!(matches!(
            leases.read(&mut store, &renewed, "app-renew", "alice", 25),
            Err(StoreError::LeaseExpired)
        ));

        let (revoked, _) = leases
            .acquire(
                &mut store,
                OpenLeaseRequest {
                    caller: "app-revoked",
                    owner: "alice",
                    item: "note",
                    mode: OpenMode::Pinned,
                    now_ms: 26,
                    ttl_ms: 100,
                },
            )
            .unwrap();
        let (other, _) = leases
            .acquire(
                &mut store,
                OpenLeaseRequest {
                    caller: "app-other",
                    owner: "alice",
                    item: "note",
                    mode: OpenMode::Pinned,
                    now_ms: 26,
                    ttl_ms: 100,
                },
            )
            .unwrap();
        assert_eq!(leases.revoke_session("app-revoked", 27).unwrap(), 1);
        assert!(matches!(
            leases.read(&mut store, &revoked, "app-revoked", "alice", 28),
            Err(StoreError::HandleClosed)
        ));
        assert!(matches!(
            leases.acquire(
                &mut store,
                OpenLeaseRequest {
                    caller: "app-revoked",
                    owner: "alice",
                    item: "note",
                    mode: OpenMode::Pinned,
                    now_ms: 28,
                    ttl_ms: 100,
                }
            ),
            Err(StoreError::LeaseDenied)
        ));
        assert!(leases
            .read(&mut store, &other, "app-other", "alice", 28)
            .is_ok());

        let (before_reopen, _) = leases
            .acquire(
                &mut store,
                OpenLeaseRequest {
                    caller: "app-reopen",
                    owner: "alice",
                    item: "note",
                    mode: OpenMode::Pinned,
                    now_ms: 29,
                    ttl_ms: 100,
                },
            )
            .unwrap();
        drop(store);
        let mut reopened = SqliteItemStore::open(&database).unwrap();
        assert!(matches!(
            leases.read(&mut reopened, &before_reopen, "app-reopen", "alice", 30),
            Err(StoreError::IncarnationMismatch)
        ));
        drop(reopened);
        drop(leases);
        fs::remove_dir_all(base).unwrap();
    }
}
