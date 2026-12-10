//! Bounded rebuildable metadata index over authoritative OzmaFS snapshots.
//!
//! The index stores only item-head metadata. Item bytes, revisions, and the
//! commit feed remain authoritative in `LocalItemStore`; callers can rebuild
//! this in-memory projection after restart or whenever its watermark is stale.

use crate::ozmafs::{validate_id, FeedPage, LocalItemStore, SnapshotEntry, StoreError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

const INDEX_PAGE_LIMIT: usize = 128;
const MAX_INDEX_ENTRIES: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexCursor {
    pub owner: String,
    pub watermark: u64,
    pub prefix: String,
    pub after_item: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexPage {
    /// Owner-local committed sequence represented by this complete index.
    pub watermark: u64,
    /// True when every item head in the source snapshot was indexed.
    pub coverage_complete: bool,
    /// Whether the source had no later feed entries when this query checked.
    /// A true value is a point-in-time observation; a concurrent commit may
    /// arrive immediately after the check.
    pub current_at_check: bool,
    pub entries: Vec<SnapshotEntry>,
    pub next: Option<IndexCursor>,
}

/// In-memory, owner-scoped index rebuilt from one stable provider snapshot.
/// It is deliberately disposable and never owns item bytes.
pub struct LocalItemIndex {
    owner: String,
    watermark: u64,
    source_root: PathBuf,
    entries: BTreeMap<String, SnapshotEntry>,
}

impl LocalItemIndex {
    /// Build a complete bounded index from a stable snapshot, paging without
    /// copying authoritative item bytes. The provider's owner-local snapshot
    /// sequence is retained as the index watermark.
    pub fn rebuild(store: &LocalItemStore, owner: &str) -> Result<Self, StoreError> {
        let source_root = store.canonical_root()?;
        let first = store.snapshot(owner, None, INDEX_PAGE_LIMIT)?;
        let watermark = first.sequence;
        let mut entries = BTreeMap::new();
        let mut page = first;
        loop {
            for entry in page.entries {
                if entries.len() >= MAX_INDEX_ENTRIES {
                    return Err(StoreError::QuotaExceeded);
                }
                entries.insert(entry.item.clone(), entry);
            }
            match page.next {
                Some(cursor) => {
                    page = store.snapshot(owner, Some(&cursor), INDEX_PAGE_LIMIT)?;
                    if page.sequence != watermark {
                        return Err(StoreError::CorruptState);
                    }
                }
                None => break,
            }
        }
        Ok(Self {
            owner: owner.to_owned(),
            watermark,
            source_root,
            entries,
        })
    }

    pub fn owner(&self) -> &str {
        &self.owner
    }

    pub fn watermark(&self) -> u64 {
        self.watermark
    }

    pub fn indexed_items(&self) -> usize {
        self.entries.len()
    }

    /// Query by an optional item-name prefix. Cursors are bound to owner,
    /// index watermark, and prefix so callers cannot mix scopes or snapshots.
    /// Freshness is checked against the authoritative feed at query time.
    pub fn query(
        &self,
        store: &LocalItemStore,
        prefix: &str,
        cursor: Option<&IndexCursor>,
        limit: usize,
    ) -> Result<IndexPage, StoreError> {
        validate_index_query(prefix, limit)?;
        if store.canonical_root()? != self.source_root {
            return Err(StoreError::Invalid(
                "index belongs to a different item store",
            ));
        }
        if let Some(cursor) = cursor {
            if cursor.owner != self.owner
                || cursor.watermark != self.watermark
                || cursor.prefix != prefix
            {
                return Err(StoreError::Invalid(
                    "index cursor belongs to another query scope",
                ));
            }
            validate_id(&cursor.after_item, "index cursor item")?;
            if !cursor.after_item.starts_with(prefix)
                || !self.entries.contains_key(&cursor.after_item)
            {
                return Err(StoreError::Invalid(
                    "index cursor item is outside this result set",
                ));
            }
        }

        let mut matches = self
            .entries
            .iter()
            .filter(|(item, _)| item.starts_with(prefix))
            .filter(|(item, _)| cursor.is_none_or(|cursor| *item > &cursor.after_item));
        let entries: Vec<_> = matches
            .by_ref()
            .take(limit.saturating_add(1))
            .map(|(_, entry)| entry.clone())
            .collect();
        let has_more = entries.len() > limit;
        let mut entries = entries;
        if has_more {
            entries.truncate(limit);
        }
        let next = if has_more {
            entries.last().map(|entry| IndexCursor {
                owner: self.owner.clone(),
                watermark: self.watermark,
                prefix: prefix.to_owned(),
                after_item: entry.item.clone(),
            })
        } else {
            None
        };

        let feed: FeedPage = store.committed_feed(&self.owner, self.watermark, 1)?;
        Ok(IndexPage {
            watermark: self.watermark,
            coverage_complete: true,
            current_at_check: feed.entries.is_empty() && !feed.has_more,
            entries,
            next,
        })
    }
}

fn validate_index_query(prefix: &str, limit: usize) -> Result<(), StoreError> {
    if !prefix.is_empty() {
        validate_id(prefix, "index prefix")?;
    }
    if limit == 0 || limit > INDEX_PAGE_LIMIT {
        return Err(StoreError::Invalid(
            "index page limit is outside the supported range",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ozmafs::LocalItemStore;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn store_root(label: &str) -> PathBuf {
        let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "ozmafs-index-{label}-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn rebuild_is_owner_scoped_complete_and_reports_later_commits() {
        let root = store_root("rebuild");
        let mut store = LocalItemStore::open(&root).unwrap();
        store.put("alice", "doc-a", "a1", 0, b"alpha").unwrap();
        store.put("bob", "hidden", "b1", 0, b"secret").unwrap();
        store.put("alice", "doc-b", "a2", 0, b"beta").unwrap();

        let index = LocalItemIndex::rebuild(&store, "alice").unwrap();
        assert_eq!(index.owner(), "alice");
        assert_eq!(index.watermark(), 2);
        assert_eq!(index.indexed_items(), 2);
        let page = index.query(&store, "doc-", None, 1).unwrap();
        assert_eq!(page.watermark, 2);
        assert!(page.coverage_complete);
        assert!(page.current_at_check);
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].item, "doc-a");
        let cursor = page.next.unwrap();
        let next = index.query(&store, "doc-", Some(&cursor), 1).unwrap();
        assert_eq!(next.entries[0].item, "doc-b");
        assert!(next.next.is_none());

        // A matching key owned by another principal never affects this
        // owner's indexed count or the query predicate result.
        store
            .put("bob", "doc-private", "b2", 0, b"not visible")
            .unwrap();
        let still_current = index.query(&store, "doc-", None, 128).unwrap();
        assert!(still_current.current_at_check);
        assert_eq!(still_current.entries.len(), 2);

        // Owner-local later commits mark the derived view stale without
        // silently claiming it reflects a newer authoritative state.
        store.put("alice", "doc-c", "a3", 0, b"gamma").unwrap();
        let stale = index.query(&store, "doc-", None, 128).unwrap();
        assert!(!stale.current_at_check);
        assert!(stale.coverage_complete);
        assert_eq!(stale.watermark, 2);
        assert_eq!(stale.entries.len(), 2);

        let rebuilt = LocalItemIndex::rebuild(&store, "alice").unwrap();
        let rebuilt_page = rebuilt.query(&store, "doc-", None, 128).unwrap();
        assert!(rebuilt_page.current_at_check);
        assert_eq!(rebuilt_page.watermark, 3);
        assert_eq!(rebuilt_page.entries.len(), 3);
        assert!(matches!(
            rebuilt.query(&store, "doc-", Some(&cursor), 1),
            Err(StoreError::Invalid(_))
        ));

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cursors_and_index_source_are_bound_and_limits_are_bounded() {
        let root = store_root("scope");
        let other_root = store_root("other-source");
        let mut store = LocalItemStore::open(&root).unwrap();
        store.put("alice", "ab", "a1", 0, b"a").unwrap();
        store.put("alice", "ac", "a2", 0, b"b").unwrap();
        let index = LocalItemIndex::rebuild(&store, "alice").unwrap();
        let first = index.query(&store, "a", None, 1).unwrap();
        let cursor = first.next.unwrap();

        assert!(matches!(
            index.query(&store, "b", Some(&cursor), 1),
            Err(StoreError::Invalid(_))
        ));
        assert!(matches!(
            index.query(&store, "a", None, 129),
            Err(StoreError::Invalid(_))
        ));
        assert!(matches!(
            index.query(&store, "a", None, 0),
            Err(StoreError::Invalid(_))
        ));
        let other = LocalItemStore::open(&other_root).unwrap();
        assert!(matches!(
            index.query(&other, "a", None, 1),
            Err(StoreError::Invalid(_))
        ));

        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(other_root).unwrap();
    }

    #[test]
    fn rebuild_covers_multiple_bounded_snapshot_pages() {
        let root = store_root("many-pages");
        let mut store = LocalItemStore::open(&root).unwrap();
        for sequence in 0..130 {
            let item = format!("item-{sequence:03}");
            let request = format!("request-{sequence:03}");
            store.put("alice", &item, &request, 0, b"x").unwrap();
        }

        let index = LocalItemIndex::rebuild(&store, "alice").unwrap();
        assert_eq!(index.indexed_items(), 130);
        assert_eq!(index.watermark(), 130);
        let first = index.query(&store, "item-", None, 128).unwrap();
        assert_eq!(first.entries.len(), 128);
        assert!(first.coverage_complete);
        assert!(first.current_at_check);
        let second = index
            .query(&store, "item-", first.next.as_ref(), 128)
            .unwrap();
        assert_eq!(second.entries.len(), 2);
        assert!(second.next.is_none());

        fs::remove_dir_all(root).unwrap();
    }
}
