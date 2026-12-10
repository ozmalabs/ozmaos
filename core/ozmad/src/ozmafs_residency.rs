//! Bounded in-memory residency cache for verified local OzmaFS item revisions.
//!
//! The local item store remains authoritative. Cache entries are owner-scoped,
//! content-addressed copies; a short-lived lease pins ready entries against
//! eviction. This module does not authenticate caller/owner strings or provide
//! remote origin, persistence, or distributed cache guarantees. Global
//! capacity pressure can affect readiness, but no other owner's metadata or
//! bytes are returned.

use crate::ozmafs::{ItemValue, LocalItemStore, StoreError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;

const MAX_ITEMS_PER_WARM: usize = 64;
const MAX_TTL_MS: u64 = 5 * 60 * 1000;
const MAX_CACHE_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResidencyError {
    Store(StoreError),
    Invalid(&'static str),
    ClockRegression,
    LeaseDenied,
    LeaseExpired,
    LeaseTableFull,
    CacheCorrupt,
    CacheReserved,
    Capacity,
    SourceIdentityMismatch,
    RandomUnavailable,
}

impl From<StoreError> for ResidencyError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResidencyLeaseToken {
    pub(crate) id: String,
    pub(crate) incarnation: String,
}

impl ResidencyLeaseToken {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn incarnation(&self) -> &str {
        &self.incarnation
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmItemRequest {
    pub item: String,
    pub revision: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarmNotReady {
    NotFound,
    RequestByteLimit,
    OwnerQuota,
    GlobalCapacity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmItemResult {
    pub item: String,
    pub revision: Option<u64>,
    pub digest: Option<String>,
    pub bytes: u64,
    pub ready: bool,
    pub not_ready: Option<WarmNotReady>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmBatch {
    pub token: Option<ResidencyLeaseToken>,
    pub expires_at_ms: Option<u64>,
    pub ready_bytes: u64,
    pub results: Vec<WarmItemResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResidencyItemValue {
    pub revision: u64,
    pub digest: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CacheKey {
    owner: String,
    digest: String,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    bytes: Vec<u8>,
    last_used: u64,
}

#[derive(Debug, Clone)]
struct LeasedItem {
    revision: u64,
    key: CacheKey,
}

#[derive(Debug, Clone)]
struct LeaseRecord {
    caller: String,
    owner: String,
    deadline_ms: u64,
    items: BTreeMap<String, LeasedItem>,
}

/// Bounded process-local cache. `LocalItemStore` remains the authority and
/// supplies every warm operation; cached bytes are independently re-hashed on
/// insertion and read. Identical bytes from different owners use separate
/// keys so one owner's presence and count do not disclose another owner's
/// data.
pub struct LocalResidencyCache {
    incarnation: String,
    global_quota_bytes: u64,
    owner_quota_bytes: u64,
    max_leases: usize,
    entries: BTreeMap<CacheKey, CacheEntry>,
    leases: BTreeMap<String, LeaseRecord>,
    sequence: u64,
    next_lease: u64,
    last_now_ms: Option<u64>,
    source_root: Option<PathBuf>,
}

impl LocalResidencyCache {
    pub fn new(
        global_quota_bytes: u64,
        owner_quota_bytes: u64,
        max_leases: usize,
    ) -> Result<Self, ResidencyError> {
        if global_quota_bytes == 0
            || global_quota_bytes > MAX_CACHE_BYTES
            || owner_quota_bytes == 0
            || owner_quota_bytes > global_quota_bytes
            || max_leases == 0
            || max_leases > 4096
        {
            return Err(ResidencyError::Invalid("cache limits"));
        }
        let mut random = [0u8; 16];
        File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut random))
            .map_err(|_| ResidencyError::RandomUnavailable)?;
        Ok(Self {
            incarnation: random.iter().map(|byte| format!("{byte:02x}")).collect(),
            global_quota_bytes,
            owner_quota_bytes,
            max_leases,
            entries: BTreeMap::new(),
            leases: BTreeMap::new(),
            sequence: 1,
            next_lease: 1,
            last_now_ms: None,
            source_root: None,
        })
    }

    /// Warm a bounded item set and lease every item that became ready. Source
    /// reads are preflighted before cache mutation; definite misses and quota
    /// boundaries are reported per item, while source corruption fails the
    /// whole operation.
    #[allow(clippy::too_many_arguments)]
    pub fn warm(
        &mut self,
        store: &LocalItemStore,
        caller: &str,
        owner: &str,
        requests: &[WarmItemRequest],
        now_ms: u64,
        ttl_ms: u64,
        request_byte_limit: u64,
    ) -> Result<WarmBatch, ResidencyError> {
        self.advance_time(now_ms)?;
        validate_id(caller, "caller")?;
        validate_id(owner, "owner")?;
        if requests.is_empty() || requests.len() > MAX_ITEMS_PER_WARM {
            return Err(ResidencyError::Invalid("warm item count"));
        }
        if ttl_ms == 0 || ttl_ms > MAX_TTL_MS {
            return Err(ResidencyError::Invalid("residency lease TTL"));
        }
        if request_byte_limit == 0 || request_byte_limit > self.global_quota_bytes {
            return Err(ResidencyError::Invalid("warm byte limit"));
        }
        if self.leases.len() >= self.max_leases {
            return Err(ResidencyError::LeaseTableFull);
        }
        let deadline_ms = now_ms
            .checked_add(ttl_ms)
            .ok_or(ResidencyError::Invalid("residency deadline overflow"))?;
        let source_root = store.canonical_root().map_err(ResidencyError::Store)?;
        if self
            .source_root
            .as_ref()
            .is_some_and(|bound| bound != &source_root)
        {
            return Err(ResidencyError::SourceIdentityMismatch);
        }

        let mut seen = BTreeSet::new();
        let mut source_values = Vec::with_capacity(requests.len());
        for request in requests {
            validate_id(&request.item, "item")?;
            if !seen.insert(request.item.as_str()) {
                return Err(ResidencyError::Invalid("duplicate warm item"));
            }
            match store.get(owner, &request.item, request.revision) {
                Ok(value) => {
                    verify_item_value(&value)?;
                    source_values.push(Some(value));
                }
                Err(StoreError::NotFound) => source_values.push(None),
                Err(error) => return Err(ResidencyError::Store(error)),
            }
        }

        // Each ready request may bump the LRU sequence once, and a cache miss
        // may bump it once more when inserting the verified bytes. Reserve the
        // worst-case headroom before eviction or insertion so counter
        // exhaustion cannot leave a partially mutated cache behind.
        let mut preflight_bytes = request_byte_limit;
        let mut possible_ready = 0u64;
        for value in source_values.iter().flatten() {
            let size = value.bytes.len() as u64;
            if size <= preflight_bytes {
                preflight_bytes -= size;
                possible_ready += 1;
                let key = CacheKey {
                    owner: owner.to_owned(),
                    digest: value.digest.clone(),
                };
                if let Some(existing) = self.entries.get(&key) {
                    verify_cached(&key, existing)?;
                }
            }
        }
        if possible_ready != 0 {
            let sequence_steps = possible_ready
                .checked_mul(2)
                .and_then(|steps| steps.checked_add(1))
                .ok_or(ResidencyError::Capacity)?;
            self.sequence
                .checked_add(sequence_steps)
                .ok_or(ResidencyError::Capacity)?;
            self.next_lease
                .checked_add(1)
                .ok_or(ResidencyError::Capacity)?;
        }

        let mut remaining_request_bytes = request_byte_limit;
        let mut ready_bytes = 0u64;
        let mut results = Vec::with_capacity(requests.len());
        let mut leased = BTreeMap::new();
        let mut protected = BTreeSet::new();
        for (request, source) in requests.iter().zip(source_values) {
            let Some(value) = source else {
                results.push(not_ready(request, WarmNotReady::NotFound));
                continue;
            };
            let size = value.bytes.len() as u64;
            if size > remaining_request_bytes {
                results.push(not_ready(request, WarmNotReady::RequestByteLimit));
                continue;
            }
            let key = CacheKey {
                owner: owner.to_owned(),
                digest: value.digest.clone(),
            };
            if !self.entries.contains_key(&key) {
                match self.reserve_capacity(owner, size, &protected) {
                    Ok(()) => {
                        self.entries.insert(
                            key.clone(),
                            CacheEntry {
                                bytes: value.bytes.clone(),
                                last_used: self.sequence,
                            },
                        );
                        self.bump_sequence()?;
                    }
                    Err(WarmNotReady::OwnerQuota) => {
                        results.push(not_ready(request, WarmNotReady::OwnerQuota));
                        continue;
                    }
                    Err(reason) => {
                        results.push(not_ready(request, reason));
                        continue;
                    }
                }
            }
            if let Some(entry) = self.entries.get_mut(&key) {
                entry.last_used = self.sequence;
            }
            self.bump_sequence()?;
            protected.insert(key.clone());
            leased.insert(
                request.item.clone(),
                LeasedItem {
                    revision: value.revision,
                    key: key.clone(),
                },
            );
            remaining_request_bytes -= size;
            ready_bytes = ready_bytes.saturating_add(size);
            results.push(WarmItemResult {
                item: request.item.clone(),
                revision: Some(value.revision),
                digest: Some(value.digest),
                bytes: size,
                ready: true,
                not_ready: None,
            });
        }

        let (token, expires_at_ms) = if leased.is_empty() {
            (None, None)
        } else {
            let id = format!("{}-lease-{}", self.incarnation, self.next_lease);
            self.next_lease = self
                .next_lease
                .checked_add(1)
                .ok_or(ResidencyError::Capacity)?;
            self.bump_sequence()?;
            self.leases.insert(
                id.clone(),
                LeaseRecord {
                    caller: caller.to_owned(),
                    owner: owner.to_owned(),
                    deadline_ms,
                    items: leased,
                },
            );
            (
                Some(ResidencyLeaseToken {
                    id,
                    incarnation: self.incarnation.clone(),
                }),
                Some(deadline_ms),
            )
        };
        self.source_root.get_or_insert(source_root);
        Ok(WarmBatch {
            token,
            expires_at_ms,
            ready_bytes,
            results,
        })
    }

    pub fn read(
        &mut self,
        token: &ResidencyLeaseToken,
        caller: &str,
        owner: &str,
        item: &str,
        now_ms: u64,
    ) -> Result<ResidencyItemValue, ResidencyError> {
        self.advance_time(now_ms)?;
        validate_id(item, "item")?;
        let leased = self
            .checked_lease(token, caller, owner)?
            .items
            .get(item)
            .cloned()
            .ok_or(ResidencyError::LeaseDenied)?;
        self.sequence
            .checked_add(1)
            .ok_or(ResidencyError::Capacity)?;
        let bytes = {
            let entry = self
                .entries
                .get_mut(&leased.key)
                .ok_or(ResidencyError::CacheCorrupt)?;
            verify_cached(&leased.key, entry)?;
            entry.last_used = self.sequence;
            entry.bytes.clone()
        };
        self.bump_sequence()?;
        Ok(ResidencyItemValue {
            revision: leased.revision,
            digest: leased.key.digest,
            bytes,
        })
    }

    pub fn release(
        &mut self,
        token: &ResidencyLeaseToken,
        caller: &str,
        owner: &str,
        now_ms: u64,
    ) -> Result<(), ResidencyError> {
        self.advance_time(now_ms)?;
        self.checked_lease(token, caller, owner)?;
        self.leases.remove(&token.id);
        Ok(())
    }

    /// Extend one caller's active lease without fetching or changing cached
    /// bytes. The authenticated caller and owner scope must match the lease.
    pub fn renew(
        &mut self,
        token: &ResidencyLeaseToken,
        caller: &str,
        owner: &str,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<u64, ResidencyError> {
        self.advance_time(now_ms)?;
        validate_id(caller, "caller")?;
        validate_id(owner, "owner")?;
        if ttl_ms == 0 || ttl_ms > MAX_TTL_MS {
            return Err(ResidencyError::Invalid("residency lease TTL"));
        }
        let deadline_ms = now_ms
            .checked_add(ttl_ms)
            .ok_or(ResidencyError::Invalid("residency deadline overflow"))?;
        self.checked_lease(token, caller, owner)?;
        self.leases
            .get_mut(&token.id)
            .ok_or(ResidencyError::LeaseDenied)?
            .deadline_ms = deadline_ms;
        Ok(deadline_ms)
    }

    pub fn revoke_caller(&mut self, caller: &str) -> usize {
        let before = self.leases.len();
        self.leases.retain(|_, lease| lease.caller != caller);
        before - self.leases.len()
    }

    /// Remove one owner's cached digest only when no active lease reserves it.
    pub fn remove(
        &mut self,
        owner: &str,
        digest: &str,
        now_ms: u64,
    ) -> Result<bool, ResidencyError> {
        self.advance_time(now_ms)?;
        let key = CacheKey {
            owner: owner.to_owned(),
            digest: digest.to_owned(),
        };
        if self.is_reserved(&key) {
            return Err(ResidencyError::CacheReserved);
        }
        Ok(self.entries.remove(&key).is_some())
    }

    pub fn expire(&mut self, now_ms: u64) -> Result<usize, ResidencyError> {
        let before = self.leases.len();
        self.advance_time(now_ms)?;
        Ok(before - self.leases.len())
    }

    fn used_bytes(&self) -> u64 {
        self.entries
            .values()
            .map(|entry| entry.bytes.len() as u64)
            .sum()
    }

    fn owner_used_bytes(&self, owner: &str) -> u64 {
        self.entries
            .iter()
            .filter(|(key, _)| key.owner == owner)
            .map(|(_, entry)| entry.bytes.len() as u64)
            .sum()
    }

    pub fn active_lease_count(&self) -> usize {
        self.leases.len()
    }

    fn reserve_capacity(
        &mut self,
        owner: &str,
        size: u64,
        protected: &BTreeSet<CacheKey>,
    ) -> Result<(), WarmNotReady> {
        if size > self.owner_quota_bytes {
            return Err(WarmNotReady::OwnerQuota);
        }
        while self.owner_used_bytes(owner).saturating_add(size) > self.owner_quota_bytes {
            if !self.evict_lru(Some(owner), protected) {
                return Err(WarmNotReady::OwnerQuota);
            }
        }
        while self.used_bytes().saturating_add(size) > self.global_quota_bytes {
            if !self.evict_lru(None, protected) {
                return Err(WarmNotReady::GlobalCapacity);
            }
        }
        Ok(())
    }

    fn evict_lru(&mut self, owner: Option<&str>, protected: &BTreeSet<CacheKey>) -> bool {
        let candidate = self
            .entries
            .iter()
            .filter(|(key, _)| owner.is_none_or(|owner| owner == key.owner))
            .filter(|(key, _)| !protected.contains(*key) && !self.is_reserved(key))
            .min_by_key(|(key, entry)| (entry.last_used, (*key).clone()))
            .map(|(key, _)| key.clone());
        candidate.is_some_and(|key| self.entries.remove(&key).is_some())
    }

    fn is_reserved(&self, key: &CacheKey) -> bool {
        self.leases
            .values()
            .any(|lease| lease.items.values().any(|item| &item.key == key))
    }

    fn checked_lease(
        &self,
        token: &ResidencyLeaseToken,
        caller: &str,
        owner: &str,
    ) -> Result<&LeaseRecord, ResidencyError> {
        if token.incarnation != self.incarnation {
            return Err(ResidencyError::LeaseDenied);
        }
        let lease = self
            .leases
            .get(&token.id)
            .ok_or(ResidencyError::LeaseDenied)?;
        if lease.caller != caller || lease.owner != owner {
            return Err(ResidencyError::LeaseDenied);
        }
        Ok(lease)
    }

    fn advance_time(&mut self, now_ms: u64) -> Result<(), ResidencyError> {
        if self.last_now_ms.is_some_and(|last| now_ms < last) {
            return Err(ResidencyError::ClockRegression);
        }
        self.last_now_ms = Some(now_ms);
        self.leases.retain(|_, lease| lease.deadline_ms > now_ms);
        Ok(())
    }

    fn bump_sequence(&mut self) -> Result<(), ResidencyError> {
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or(ResidencyError::Capacity)?;
        Ok(())
    }
}

fn not_ready(request: &WarmItemRequest, reason: WarmNotReady) -> WarmItemResult {
    WarmItemResult {
        item: request.item.clone(),
        revision: None,
        digest: None,
        bytes: 0,
        ready: false,
        not_ready: Some(reason),
    }
}

fn verify_item_value(value: &ItemValue) -> Result<(), ResidencyError> {
    if format!("{:x}", Sha256::digest(&value.bytes)) != value.digest {
        return Err(ResidencyError::CacheCorrupt);
    }
    Ok(())
}

fn verify_cached(key: &CacheKey, entry: &CacheEntry) -> Result<(), ResidencyError> {
    if format!("{:x}", Sha256::digest(&entry.bytes)) != key.digest {
        return Err(ResidencyError::CacheCorrupt);
    }
    Ok(())
}

fn validate_id(value: &str, field: &'static str) -> Result<(), ResidencyError> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-:@".contains(&b))
    {
        return Err(ResidencyError::Invalid(field));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn root(label: &str) -> PathBuf {
        let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ozmafs-residency-{label}-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn request(item: &str) -> WarmItemRequest {
        WarmItemRequest {
            item: item.to_owned(),
            revision: None,
        }
    }

    fn item_digest(store: &LocalItemStore, owner: &str, item: &str) -> String {
        store.get(owner, item, None).unwrap().digest
    }

    #[test]
    fn warm_is_partial_bounded_and_owner_scoped() {
        let root = root("partial");
        let mut store = LocalItemStore::open(&root).unwrap();
        store.put("alice", "a", "a1", 0, b"1234").unwrap();
        store.put("alice", "b", "b1", 0, b"5678").unwrap();
        store.put("alice", "c", "c1", 0, b"90ab").unwrap();
        let mut cache = LocalResidencyCache::new(16, 12, 8).unwrap();
        let batch = cache
            .warm(
                &store,
                "session-a",
                "alice",
                &[request("a"), request("b"), request("c")],
                10,
                100,
                5,
            )
            .unwrap();
        assert_eq!(batch.ready_bytes, 4);
        assert!(batch.results[0].ready);
        assert_eq!(
            batch.results[1].not_ready,
            Some(WarmNotReady::RequestByteLimit)
        );
        assert_eq!(
            batch.results[2].not_ready,
            Some(WarmNotReady::RequestByteLimit)
        );
        let token = batch.token.unwrap();
        assert_eq!(
            cache
                .read(&token, "session-a", "alice", "a", 11)
                .unwrap()
                .bytes,
            b"1234"
        );
        assert_eq!(
            cache.read(&token, "session-b", "alice", "a", 11),
            Err(ResidencyError::LeaseDenied)
        );
        cache.release(&token, "session-a", "alice", 12).unwrap();
        assert_eq!(
            cache.read(&token, "session-a", "alice", "a", 12),
            Err(ResidencyError::LeaseDenied)
        );
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn active_reservations_block_eviction_but_idle_lru_entries_are_reclaimed() {
        let root = root("eviction");
        let mut store = LocalItemStore::open(&root).unwrap();
        store.put("alice", "a", "a1", 0, b"aaaa").unwrap();
        store.put("alice", "b", "b1", 0, b"bbbb").unwrap();
        store.put("alice", "c", "c1", 0, b"cccc").unwrap();
        let mut cache = LocalResidencyCache::new(8, 8, 8).unwrap();
        let a = cache
            .warm(&store, "session-a", "alice", &[request("a")], 1, 100, 4)
            .unwrap();
        let a_token = a.token.unwrap();
        let b = cache
            .warm(&store, "session-a", "alice", &[request("b")], 2, 100, 4)
            .unwrap();
        let b_token = b.token.unwrap();
        cache.release(&b_token, "session-a", "alice", 3).unwrap();

        let c = cache
            .warm(&store, "session-a", "alice", &[request("c")], 4, 100, 4)
            .unwrap();
        assert!(c.results[0].ready);
        assert!(!cache.entries.contains_key(&CacheKey {
            owner: "alice".into(),
            digest: item_digest(&store, "alice", "b"),
        }));
        assert_eq!(
            cache
                .read(&a_token, "session-a", "alice", "a", 5)
                .unwrap()
                .bytes,
            b"aaaa"
        );
        assert_eq!(
            cache.remove("alice", &item_digest(&store, "alice", "a"), 6),
            Err(ResidencyError::CacheReserved)
        );
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn another_callers_active_lease_protects_cache_entry_from_eviction() {
        let root = root("cross-caller-reservation");
        let mut store = LocalItemStore::open(&root).unwrap();
        store.put("alice", "a", "a1", 0, b"aaaa").unwrap();
        store.put("bob", "b", "b1", 0, b"bbbb").unwrap();
        store.put("carol", "c", "c1", 0, b"cccc").unwrap();
        let mut cache = LocalResidencyCache::new(8, 8, 8).unwrap();
        let a = cache
            .warm(&store, "session-a", "alice", &[request("a")], 1, 100, 4)
            .unwrap()
            .token
            .unwrap();
        let b = cache
            .warm(&store, "session-b", "bob", &[request("b")], 2, 100, 4)
            .unwrap()
            .token
            .unwrap();

        let c = cache
            .warm(&store, "session-c", "carol", &[request("c")], 3, 100, 4)
            .unwrap();
        assert_eq!(c.results[0].not_ready, Some(WarmNotReady::GlobalCapacity));
        assert_eq!(
            cache.read(&a, "session-a", "alice", "a", 4).unwrap().bytes,
            b"aaaa"
        );
        assert_eq!(
            cache.read(&b, "session-b", "bob", "b", 4).unwrap().bytes,
            b"bbbb"
        );
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn scoped_cache_removal_preserves_origin_and_other_owner_entry() {
        let root = root("scoped-removal");
        let mut store = LocalItemStore::open(&root).unwrap();
        store.put("alice", "a", "a1", 0, b"shared").unwrap();
        store.put("bob", "b", "b1", 0, b"shared").unwrap();
        let mut cache = LocalResidencyCache::new(32, 16, 8).unwrap();
        let alice = cache
            .warm(&store, "session-a", "alice", &[request("a")], 1, 100, 16)
            .unwrap()
            .token
            .unwrap();
        let bob = cache
            .warm(&store, "session-b", "bob", &[request("b")], 2, 100, 16)
            .unwrap()
            .token
            .unwrap();
        let digest = item_digest(&store, "alice", "a");
        cache.release(&alice, "session-a", "alice", 3).unwrap();
        cache.release(&bob, "session-b", "bob", 3).unwrap();

        assert!(cache.remove("alice", &digest, 4).unwrap());
        assert_eq!(store.get("alice", "a", None).unwrap().bytes, b"shared");
        assert!(cache.entries.contains_key(&CacheKey {
            owner: "bob".into(),
            digest: digest.clone(),
        }));
        let rewarmed = cache
            .warm(&store, "session-a", "alice", &[request("a")], 5, 100, 16)
            .unwrap();
        assert!(rewarmed.results[0].ready);
        assert_eq!(rewarmed.results[0].digest.as_deref(), Some(digest.as_str()));
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn owner_quota_and_global_reservations_isolate_capacity_until_expiry() {
        let root = root("owner-quota");
        let mut store = LocalItemStore::open(&root).unwrap();
        store.put("alice", "a", "a1", 0, b"aaaa").unwrap();
        store.put("alice", "x", "x1", 0, b"xx").unwrap();
        store.put("bob", "b", "b1", 0, b"bbb").unwrap();
        let mut cache = LocalResidencyCache::new(6, 4, 8).unwrap();
        let alice = cache
            .warm(&store, "session-a", "alice", &[request("a")], 1, 5, 4)
            .unwrap();
        assert!(alice.results[0].ready);
        let alice_over_quota = cache
            .warm(&store, "session-a", "alice", &[request("x")], 2, 5, 2)
            .unwrap();
        assert_eq!(
            alice_over_quota.results[0].not_ready,
            Some(WarmNotReady::OwnerQuota)
        );
        let bob = cache
            .warm(&store, "session-b", "bob", &[request("b")], 2, 5, 3)
            .unwrap();
        assert_eq!(bob.results[0].not_ready, Some(WarmNotReady::GlobalCapacity));
        assert_eq!(cache.owner_used_bytes("alice"), 4);
        assert_eq!(cache.owner_used_bytes("bob"), 0);

        cache.expire(6).unwrap();
        let bob = cache
            .warm(&store, "session-b", "bob", &[request("b")], 7, 5, 3)
            .unwrap();
        assert!(bob.results[0].ready);
        assert_eq!(cache.owner_used_bytes("alice"), 0);
        assert_eq!(cache.owner_used_bytes("bob"), 3);
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn expired_lease_denies_read_and_releases_entry_for_other_owner() {
        let root = root("expiry-read");
        let mut store = LocalItemStore::open(&root).unwrap();
        store.put("alice", "a", "a1", 0, b"aaaa").unwrap();
        store.put("bob", "b", "b1", 0, b"bbbb").unwrap();
        let mut cache = LocalResidencyCache::new(4, 4, 8).unwrap();
        let alice = cache
            .warm(&store, "session-a", "alice", &[request("a")], 10, 5, 4)
            .unwrap()
            .token
            .unwrap();
        assert_eq!(
            cache
                .read(&alice, "session-a", "alice", "a", 14)
                .unwrap()
                .bytes,
            b"aaaa"
        );
        assert_eq!(
            cache.read(&alice, "session-a", "alice", "a", 15),
            Err(ResidencyError::LeaseDenied)
        );
        assert_eq!(cache.active_lease_count(), 0);

        let bob = cache
            .warm(&store, "session-b", "bob", &[request("b")], 15, 5, 4)
            .unwrap();
        assert!(bob.results[0].ready);
        assert_eq!(cache.owner_used_bytes("alice"), 0);
        assert_eq!(cache.owner_used_bytes("bob"), 4);
        assert_eq!(store.get("alice", "a", None).unwrap().bytes, b"aaaa");
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn renewal_checks_scope_ttl_expiry_and_extends_from_current_time() {
        let root = root("renew");
        let mut store = LocalItemStore::open(&root).unwrap();
        store.put("alice", "a", "a1", 0, b"bytes").unwrap();
        let mut cache = LocalResidencyCache::new(64, 64, 8).unwrap();
        let token = cache
            .warm(&store, "session-a", "alice", &[request("a")], 10, 5, 5)
            .unwrap()
            .token
            .unwrap();
        assert_eq!(
            cache.renew(&token, "other-session", "alice", 11, 10),
            Err(ResidencyError::LeaseDenied)
        );
        assert_eq!(
            cache.renew(&token, "session-a", "bob", 12, 10),
            Err(ResidencyError::LeaseDenied)
        );
        assert_eq!(
            cache.renew(&token, "session-a", "alice", 12, 0),
            Err(ResidencyError::Invalid("residency lease TTL"))
        );
        assert_eq!(
            cache.renew(&token, "session-a", "alice", 12, 5 * 60 * 1000 + 1),
            Err(ResidencyError::Invalid("residency lease TTL"))
        );
        assert_eq!(cache.renew(&token, "session-a", "alice", 12, 20), Ok(32));
        assert_eq!(
            cache
                .read(&token, "session-a", "alice", "a", 31)
                .unwrap()
                .bytes,
            b"bytes"
        );
        assert_eq!(
            cache.renew(&token, "session-a", "alice", 32, 10),
            Err(ResidencyError::LeaseDenied)
        );
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cache_digest_is_checked_on_every_leased_read() {
        let root = root("corrupt");
        let mut store = LocalItemStore::open(&root).unwrap();
        store.put("alice", "a", "a1", 0, b"verified").unwrap();
        let mut cache = LocalResidencyCache::new(64, 64, 8).unwrap();
        let batch = cache
            .warm(&store, "session-a", "alice", &[request("a")], 1, 100, 64)
            .unwrap();
        let token = batch.token.unwrap();
        let key = CacheKey {
            owner: "alice".into(),
            digest: item_digest(&store, "alice", "a"),
        };
        cache.entries.get_mut(&key).unwrap().bytes[0] ^= 1;
        assert_eq!(
            cache.read(&token, "session-a", "alice", "a", 2),
            Err(ResidencyError::CacheCorrupt)
        );
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cache_digest_corruption_is_preflighted_before_batch_mutation() {
        let root = root("corrupt-warm");
        let mut store = LocalItemStore::open(&root).unwrap();
        store.put("alice", "a", "a1", 0, b"aaaa").unwrap();
        store.put("alice", "b", "b1", 0, b"bbbb").unwrap();
        let mut cache = LocalResidencyCache::new(16, 16, 8).unwrap();
        let batch = cache
            .warm(&store, "session-a", "alice", &[request("b")], 1, 100, 8)
            .unwrap();
        let token = batch.token.unwrap();
        let key_b = CacheKey {
            owner: "alice".into(),
            digest: item_digest(&store, "alice", "b"),
        };
        cache.entries.get_mut(&key_b).unwrap().bytes[0] ^= 1;
        let sequence_before = cache.sequence;
        let entry_keys_before: BTreeSet<_> = cache.entries.keys().cloned().collect();
        let lease_count_before = cache.leases.len();

        assert_eq!(
            cache.warm(
                &store,
                "session-a",
                "alice",
                &[request("a"), request("b")],
                2,
                100,
                8,
            ),
            Err(ResidencyError::CacheCorrupt)
        );
        assert_eq!(
            cache.entries.keys().cloned().collect::<BTreeSet<_>>(),
            entry_keys_before
        );
        assert_eq!(cache.sequence, sequence_before);
        assert_eq!(cache.leases.len(), lease_count_before);
        assert_eq!(cache.leases.len(), 1);
        assert_eq!(
            cache.leases.keys().next().map(String::as_str),
            Some(token.id())
        );

        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn counter_exhaustion_is_preflighted_before_cache_mutation() {
        let root = root("counter-exhaustion");
        let mut store = LocalItemStore::open(&root).unwrap();
        store.put("alice", "a", "a1", 0, b"aaaa").unwrap();
        store.put("alice", "b", "b1", 0, b"bbbb").unwrap();

        let mut sequence_exhausted = LocalResidencyCache::new(4, 4, 8).unwrap();
        let initial = sequence_exhausted
            .warm(&store, "session-a", "alice", &[request("a")], 1, 10, 4)
            .unwrap();
        sequence_exhausted
            .release(&initial.token.unwrap(), "session-a", "alice", 1)
            .unwrap();
        let cached_a = CacheKey {
            owner: "alice".into(),
            digest: item_digest(&store, "alice", "a"),
        };
        let digest_b = item_digest(&store, "alice", "b");
        sequence_exhausted.sequence = u64::MAX - 2;
        assert_eq!(
            sequence_exhausted.warm(&store, "session-a", "alice", &[request("b")], 2, 10, 4,),
            Err(ResidencyError::Capacity)
        );
        assert!(sequence_exhausted.entries.contains_key(&cached_a));
        assert!(!sequence_exhausted.entries.contains_key(&CacheKey {
            owner: "alice".into(),
            digest: digest_b,
        }));
        assert!(sequence_exhausted.leases.is_empty());

        let mut lease_id_exhausted = LocalResidencyCache::new(8, 8, 8).unwrap();
        lease_id_exhausted.next_lease = u64::MAX;
        assert_eq!(
            lease_id_exhausted.warm(&store, "session-a", "alice", &[request("a")], 1, 10, 4,),
            Err(ResidencyError::Capacity)
        );
        assert!(lease_id_exhausted.entries.is_empty());
        assert!(lease_id_exhausted.leases.is_empty());
        assert_eq!(lease_id_exhausted.sequence, 1);

        let mut read_sequence_exhausted = LocalResidencyCache::new(8, 8, 8).unwrap();
        let token = read_sequence_exhausted
            .warm(&store, "session-a", "alice", &[request("a")], 1, 10, 4)
            .unwrap()
            .token
            .unwrap();
        let key = CacheKey {
            owner: "alice".into(),
            digest: item_digest(&store, "alice", "a"),
        };
        let last_used = read_sequence_exhausted.entries[&key].last_used;
        read_sequence_exhausted.sequence = u64::MAX;
        assert_eq!(
            read_sequence_exhausted.read(&token, "session-a", "alice", "a", 2),
            Err(ResidencyError::Capacity)
        );
        assert_eq!(read_sequence_exhausted.entries[&key].last_used, last_used);

        drop(store);
        fs::remove_dir_all(root).unwrap();
    }
}
