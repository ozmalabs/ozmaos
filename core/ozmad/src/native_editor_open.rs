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
use crate::{
    document_import::{self, DocumentImportError, DocumentImportFormat},
    document_ir::{DocumentIr, DocumentIrError},
    document_outline::DocumentHeadingIndex,
};
use sha2::{Digest, Sha256};

const EDITOR_LEASE_TTL_MS: u64 = 5 * 60 * 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FollowResult {
    Unchanged,
    Updated { revision: u64 },
    RemoteChangeWhileDirty { revision: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditorDocumentProjectionError {
    UnsavedBuffer,
    Import(DocumentImportError),
    Outline(DocumentIrError),
}

impl std::fmt::Display for EditorDocumentProjectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsavedBuffer => {
                f.write_str("cannot create a source-bound projection from an unsaved buffer")
            }
            Self::Import(error) => error.fmt(f),
            Self::Outline(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for EditorDocumentProjectionError {}

impl From<DocumentImportError> for EditorDocumentProjectionError {
    fn from(value: DocumentImportError) -> Self {
        Self::Import(value)
    }
}

impl From<DocumentIrError> for EditorDocumentProjectionError {
    fn from(value: DocumentIrError) -> Self {
        Self::Outline(value)
    }
}

/// State for one editor tab. A remote commit never overwrites a dirty buffer;
/// the editor receives the conflicting revision and must resolve it itself.
pub struct NativeEditorOpen {
    caller: String,
    owner: String,
    item: String,
    token: OpenLeaseToken,
    base_revision: u64,
    base_digest: String,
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
            base_digest: value.digest,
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

    /// Create a read-only structured projection from this open tab's exact
    /// provider revision. `provider` must come from trusted provider context.
    /// Dirty buffers are rejected so unsaved editor text is never labeled as
    /// the bytes of the persisted revision.
    pub fn document_projection(
        &self,
        format: DocumentImportFormat,
        provider: &str,
    ) -> Result<DocumentIr, EditorDocumentProjectionError> {
        if self.dirty {
            return Err(EditorDocumentProjectionError::UnsavedBuffer);
        }
        let value = ItemValue {
            revision: self.base_revision,
            digest: self.base_digest.clone(),
            bytes: self.buffer.clone(),
        };
        document_import::import_item_revision(
            format,
            provider,
            &self.item,
            self.base_revision,
            value,
        )
        .map_err(Into::into)
    }

    /// Build a heading navigation index for the current clean persisted
    /// document revision. The resulting index remains pinned if this tab later
    /// follows a newer revision.
    pub fn document_heading_index(
        &self,
        format: DocumentImportFormat,
        provider: &str,
    ) -> Result<DocumentHeadingIndex, EditorDocumentProjectionError> {
        let document = self.document_projection(format, provider)?;
        DocumentHeadingIndex::build(&document).map_err(Into::into)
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
                self.base_digest = format!("{:x}", Sha256::digest(&self.buffer));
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
        self.base_digest = value.digest;
        self.buffer = value.bytes;
        self.dirty = false;
        self.pending_remote_revision = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document_ir::{DocumentBlock, DocumentSource};
    use std::fs;
    use std::io::{Cursor, Write};
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    const ODT_MIMETYPE: &str = "application/vnd.oasis.opendocument.text";
    const ODT_MANIFEST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.3"><manifest:file-entry manifest:full-path="/" manifest:version="1.3" manifest:media-type="application/vnd.oasis.opendocument.text"/><manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/></manifest:manifest>"#;

    fn external_odt(paragraph: &str) -> Vec<u8> {
        let content = format!(
            r#"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" office:version="1.3"><office:body><office:text><text:h text:outline-level="1">Navigation</text:h><text:p>{paragraph}</text:p></office:text></office:body></office:document-content>"#
        );
        let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
        archive
            .start_file(
                "mimetype",
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
            )
            .unwrap();
        archive.write_all(ODT_MIMETYPE.as_bytes()).unwrap();
        for (name, bytes) in [
            ("content.xml", content.as_bytes()),
            ("META-INF/manifest.xml", ODT_MANIFEST.as_bytes()),
        ] {
            archive
                .start_file(name, SimpleFileOptions::default())
                .unwrap();
            archive.write_all(bytes).unwrap();
        }
        archive.finish().unwrap().into_inner()
    }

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
    fn editor_projection_uses_followed_persisted_revision_and_rejects_dirty_buffer() {
        let (path, mut store, mut leases) = fixture("document-projection");
        let first = external_odt("First revision");
        store.put("owner", "doc.odt", "seed", 0, &first).unwrap();
        let mut editor =
            NativeEditorOpen::open(&mut leases, &store, "session", "owner", "doc.odt", 1).unwrap();

        let second = external_odt("Followed revision");
        store
            .put("owner", "doc.odt", "replace", 1, &second)
            .unwrap();
        assert_eq!(
            editor
                .follow(&mut leases, &store, 2, "follow-new-revision", 16)
                .unwrap(),
            FollowResult::Updated { revision: 2 }
        );

        let projection = editor
            .document_projection(DocumentImportFormat::OdtV1, "local-item-store")
            .unwrap();
        assert_eq!(
            projection.source,
            DocumentSource {
                provider: "local-item-store".into(),
                item_id: "doc.odt".into(),
                revision: 2,
                source_sha256: format!("{:x}", Sha256::digest(&second)),
            }
        );
        assert_eq!(
            projection.blocks,
            vec![
                DocumentBlock::Heading {
                    id: "odt-block-00000000".into(),
                    level: 1,
                    text: "Navigation".into(),
                },
                DocumentBlock::Paragraph {
                    id: "odt-block-00000001".into(),
                    text: "Followed revision".into(),
                },
            ]
        );
        let heading_index = editor
            .document_heading_index(DocumentImportFormat::OdtV1, "local-item-store")
            .unwrap();
        assert_eq!(heading_index.source(), &projection.source);
        assert_eq!(
            heading_index.document_ir_sha256(),
            projection.digest().unwrap()
        );
        assert_eq!(heading_index.headings().len(), 1);
        assert_eq!(
            heading_index
                .heading(&projection.source, "odt-block-00000000")
                .unwrap()
                .text,
            "Navigation"
        );

        editor.replace_buffer(external_odt("unsaved edit"));
        assert_eq!(
            editor.document_projection(DocumentImportFormat::OdtV1, "local-item-store"),
            Err(EditorDocumentProjectionError::UnsavedBuffer)
        );
        editor.close(&mut leases, 3).unwrap();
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
