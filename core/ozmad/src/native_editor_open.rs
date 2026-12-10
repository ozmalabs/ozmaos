//! Minimal native-editor document open/follow adapter over OzmaFS leases.
//!
//! The editor keeps one broker lease per document open and polls the bounded
//! observation API on demand. This module does not install path watchers or
//! authenticate its caller/owner strings; those values must come from trusted
//! broker/session context. The provider remains authoritative for reads and
//! compare-and-swap publication.

use crate::ozmafs::{
    DurableOpenLeaseManager, ItemValue, LocalItemStore, ObserveLeaseRequest, OpenLeaseRequest,
    OpenLeaseToken, OpenMode, PutReceipt, ReceiptOutcome, StoreError,
};

const EDITOR_LEASE_TTL_MS: u64 = 5 * 60 * 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FollowResult {
    Unchanged,
    Updated { revision: u64 },
    RemoteChangeWhileDirty { revision: u64 },
}

/// State for one editor tab. A remote commit never overwrites a dirty buffer;
/// the editor receives the conflicting revision and must resolve it itself.
pub struct NativeEditorOpen {
    caller: String,
    owner: String,
    item: String,
    token: OpenLeaseToken,
    base_revision: u64,
    buffer: Vec<u8>,
    dirty: bool,
    pending_remote_revision: Option<u64>,
}

impl NativeEditorOpen {
    /// Open the current item with a following lease. Callers should serialize
    /// this operation with local provider commits so bytes and initial
    /// observation boundary describe one consistent provider cut.
    pub fn open(
        leases: &mut DurableOpenLeaseManager,
        store: &LocalItemStore,
        caller: &str,
        owner: &str,
        item: &str,
        now_ms: u64,
    ) -> Result<Self, StoreError> {
        let (token, value) = leases.acquire(
            store,
            OpenLeaseRequest {
                caller,
                owner,
                item,
                mode: OpenMode::Following,
                now_ms,
                ttl_ms: EDITOR_LEASE_TTL_MS,
            },
        )?;
        Ok(Self {
            caller: caller.to_owned(),
            owner: owner.to_owned(),
            item: item.to_owned(),
            token,
            base_revision: value.revision,
            buffer: value.bytes,
            dirty: false,
            pending_remote_revision: None,
        })
    }

    pub fn item(&self) -> &str {
        &self.item
    }

    pub fn base_revision(&self) -> u64 {
        self.base_revision
    }

    pub fn buffer(&self) -> &[u8] {
        &self.buffer
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn pending_remote_revision(&self) -> Option<u64> {
        self.pending_remote_revision
    }

    pub fn replace_buffer(&mut self, bytes: Vec<u8>) {
        self.buffer = bytes;
        self.dirty = true;
    }

    /// Poll one bounded commit batch. The supplied request ID must be unique
    /// per logical poll and stable across retries of that poll.
    pub fn follow(
        &mut self,
        leases: &mut DurableOpenLeaseManager,
        store: &LocalItemStore,
        now_ms: u64,
        request_id: &str,
        limit: usize,
    ) -> Result<FollowResult, StoreError> {
        let batch = leases.observe_with_receipt(
            store,
            &self.token,
            ObserveLeaseRequest {
                caller: &self.caller,
                owner: &self.owner,
                now_ms,
                request_id,
                limit,
            },
        )?;
        let Some(revision) = batch.changes.last().map(|change| change.revision) else {
            return Ok(FollowResult::Unchanged);
        };
        if revision <= self.base_revision {
            return Ok(FollowResult::Unchanged);
        }
        if self.dirty {
            self.pending_remote_revision = Some(
                self.pending_remote_revision
                    .map_or(revision, |old| old.max(revision)),
            );
            return Ok(FollowResult::RemoteChangeWhileDirty { revision });
        }
        let value = leases.read(store, &self.token, &self.caller, &self.owner, now_ms)?;
        self.apply_value(value);
        Ok(FollowResult::Updated {
            revision: self.base_revision,
        })
    }

    /// Publish the current buffer against its base revision. A conflict keeps
    /// the dirty buffer intact and reports the authoritative head revision.
    pub fn save(
        &mut self,
        store: &mut LocalItemStore,
        request_id: &str,
    ) -> Result<PutReceipt, StoreError> {
        let receipt = match store.put(
            &self.owner,
            &self.item,
            request_id,
            self.base_revision,
            &self.buffer,
        ) {
            Ok(receipt) => receipt,
            Err(StoreError::Conflict { .. } | StoreError::QuotaExceeded) => store
                .lookup_receipt(&self.owner, request_id)
                .ok_or(StoreError::CorruptState)?,
            Err(error) => return Err(error),
        };
        if let ReceiptOutcome::Conflict { current_revision } = &receipt.outcome {
            self.pending_remote_revision = Some(
                self.pending_remote_revision
                    .map_or(*current_revision, |old| old.max(*current_revision)),
            );
        }
        if receipt.outcome == ReceiptOutcome::Committed {
            if let Some(revision) = receipt.revision {
                self.base_revision = revision;
                self.dirty = false;
                self.pending_remote_revision = None;
            }
        }
        Ok(receipt)
    }

    pub fn renew(
        &self,
        leases: &mut DurableOpenLeaseManager,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<u64, StoreError> {
        leases.renew(&self.token, &self.caller, &self.owner, now_ms, ttl_ms)
    }

    pub fn close(
        self,
        leases: &mut DurableOpenLeaseManager,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        leases.release(&self.token, &self.caller, &self.owner, now_ms)
    }

    fn apply_value(&mut self, value: ItemValue) {
        self.base_revision = value.revision;
        self.buffer = value.bytes;
        self.dirty = false;
        self.pending_remote_revision = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn root(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "ozma-editor-open-{}-{label}-{nonce}",
            std::process::id()
        ))
    }

    fn fixture(label: &str) -> (PathBuf, LocalItemStore, DurableOpenLeaseManager) {
        let path = root(label);
        let store = LocalItemStore::open(path.join("items")).unwrap();
        let leases = DurableOpenLeaseManager::open(path.join("leases"), 16).unwrap();
        (path, store, leases)
    }

    #[test]
    fn open_captures_latest_head_and_follow_delivers_only_later_commits() {
        let (path, mut store, mut leases) = fixture("open-cut");
        store.put("owner", "doc", "before-open", 0, b"A").unwrap();
        let mut editor =
            NativeEditorOpen::open(&mut leases, &store, "session", "owner", "doc", 1).unwrap();
        assert_eq!(editor.buffer(), b"A");
        store.put("owner", "doc", "after-open", 1, b"B").unwrap();
        assert_eq!(
            editor.follow(&mut leases, &store, 2, "poll-1", 16).unwrap(),
            FollowResult::Updated { revision: 2 }
        );
        assert_eq!(editor.buffer(), b"B");
        assert_eq!(editor.base_revision(), 2);
        editor.close(&mut leases, 3).unwrap();
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn follow_preserves_dirty_buffer_and_save_conflicts_against_remote_head() {
        let (path, mut store, mut leases) = fixture("dirty-buffer");
        store.put("owner", "doc", "seed", 0, b"A").unwrap();
        let mut editor =
            NativeEditorOpen::open(&mut leases, &store, "session", "owner", "doc", 1).unwrap();
        editor.replace_buffer(b"local".to_vec());
        store.put("owner", "doc", "remote", 1, b"remote").unwrap();
        assert_eq!(
            editor
                .follow(&mut leases, &store, 2, "poll-remote", 16)
                .unwrap(),
            FollowResult::RemoteChangeWhileDirty { revision: 2 }
        );
        assert_eq!(editor.buffer(), b"local");
        assert_eq!(editor.pending_remote_revision(), Some(2));
        let receipt = editor.save(&mut store, "save-local").unwrap();
        assert_eq!(
            receipt.outcome,
            ReceiptOutcome::Conflict {
                current_revision: 2
            }
        );
        assert_eq!(editor.buffer(), b"local");
        assert!(editor.is_dirty());
        editor.close(&mut leases, 3).unwrap();
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn save_conflict_without_prior_poll_records_remote_revision() {
        let (path, mut store, mut leases) = fixture("save-conflict-without-poll");
        store.put("owner", "doc", "seed", 0, b"A").unwrap();
        let mut editor =
            NativeEditorOpen::open(&mut leases, &store, "session", "owner", "doc", 1).unwrap();
        editor.replace_buffer(b"local".to_vec());
        store.put("owner", "doc", "remote", 1, b"remote").unwrap();

        let receipt = editor.save(&mut store, "save-without-poll").unwrap();
        assert_eq!(
            receipt.outcome,
            ReceiptOutcome::Conflict {
                current_revision: 2
            }
        );
        assert_eq!(editor.pending_remote_revision(), Some(2));
        assert_eq!(editor.buffer(), b"local");
        assert!(editor.is_dirty());

        editor.close(&mut leases, 3).unwrap();
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn bounded_follow_batches_keep_dirty_buffer_and_track_latest_remote_revision() {
        let (path, mut store, mut leases) = fixture("dirty-bounded-follow");
        store.put("owner", "doc", "seed", 0, b"A").unwrap();
        let mut editor =
            NativeEditorOpen::open(&mut leases, &store, "session", "owner", "doc", 1).unwrap();
        editor.replace_buffer(b"local edit".to_vec());

        store.put("owner", "doc", "remote-b", 1, b"B").unwrap();
        store.put("owner", "doc", "remote-c", 2, b"C").unwrap();
        store.put("owner", "doc", "remote-d", 3, b"D").unwrap();

        for (request_id, expected_revision) in [("poll-b", 2), ("poll-c", 3), ("poll-d", 4)] {
            assert_eq!(
                editor
                    .follow(&mut leases, &store, expected_revision, request_id, 1)
                    .unwrap(),
                FollowResult::RemoteChangeWhileDirty {
                    revision: expected_revision
                }
            );
            assert_eq!(editor.pending_remote_revision(), Some(expected_revision));
            assert_eq!(editor.buffer(), b"local edit");
            assert!(editor.is_dirty());
        }

        let receipt = editor
            .save(&mut store, "save-after-remote-batches")
            .unwrap();
        assert_eq!(
            receipt.outcome,
            ReceiptOutcome::Conflict {
                current_revision: 4
            }
        );
        assert_eq!(editor.pending_remote_revision(), Some(4));
        assert_eq!(editor.buffer(), b"local edit");
        assert!(editor.is_dirty());
        editor.close(&mut leases, 5).unwrap();
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn session_revocation_closes_editor_open() {
        let (path, store, mut leases) = fixture("revocation");
        let mut store = store;
        store.put("owner", "doc", "seed", 0, b"A").unwrap();
        let editor =
            NativeEditorOpen::open(&mut leases, &store, "session", "owner", "doc", 1).unwrap();
        assert_eq!(leases.revoke_session("session", 2).unwrap(), 1);
        assert_eq!(
            editor.renew(&mut leases, 2, 100),
            Err(StoreError::HandleClosed)
        );
        fs::remove_dir_all(path).unwrap();
    }
}
