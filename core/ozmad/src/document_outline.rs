//! Read-only, revision-scoped heading navigation over Document IR.
//!
//! This is an in-memory per-document outline for editor navigation. It is not
//! a persistent or cross-document search index and does not grant source access.

use crate::document_ir::{DocumentBlock, DocumentIr, DocumentIrError, DocumentSource};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentHeading {
    pub block_id: String,
    pub level: u8,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentHeadingIndex {
    source: DocumentSource,
    document_ir_sha256: String,
    headings: Vec<DocumentHeading>,
}

impl DocumentHeadingIndex {
    /// Build a stable outline pinned to one validated IR document and source
    /// revision. Heading order follows the document's block order.
    pub fn build(document: &DocumentIr) -> Result<Self, DocumentIrError> {
        let document_ir_sha256 = document.digest()?;
        let headings = document
            .blocks
            .iter()
            .filter_map(|block| match block {
                DocumentBlock::Heading { id, level, text } => Some(DocumentHeading {
                    block_id: id.clone(),
                    level: *level,
                    text: text.clone(),
                }),
                DocumentBlock::Paragraph { .. } | DocumentBlock::Table { .. } => None,
            })
            .collect();
        Ok(Self {
            source: document.source.clone(),
            document_ir_sha256,
            headings,
        })
    }

    pub fn source(&self) -> &DocumentSource {
        &self.source
    }

    pub fn document_ir_sha256(&self) -> &str {
        &self.document_ir_sha256
    }

    pub fn headings(&self) -> &[DocumentHeading] {
        &self.headings
    }

    /// Resolve a navigation target only when the caller still has this exact
    /// source revision. This prevents reuse of anchors after a tab follows an
    /// updated document.
    pub fn heading(
        &self,
        expected_source: &DocumentSource,
        block_id: &str,
    ) -> Option<&DocumentHeading> {
        if expected_source != &self.source {
            return None;
        }
        self.headings
            .iter()
            .find(|heading| heading.block_id == block_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document_ir::{DocumentBlock, DOCUMENT_IR_VERSION};
    use sha2::Digest;

    fn document(revision: u64, heading_text: &str) -> DocumentIr {
        DocumentIr {
            schema_version: DOCUMENT_IR_VERSION,
            source: DocumentSource {
                provider: "workspace".into(),
                item_id: "guide.odt".into(),
                revision,
                source_sha256: format!("{:x}", sha2::Sha256::digest(revision.to_be_bytes())),
            },
            blocks: vec![
                DocumentBlock::Heading {
                    id: "h-intro".into(),
                    level: 1,
                    text: heading_text.into(),
                },
                DocumentBlock::Paragraph {
                    id: "p-intro".into(),
                    text: "Body text".into(),
                },
                DocumentBlock::Heading {
                    id: "h-details".into(),
                    level: 2,
                    text: "Details".into(),
                },
            ],
        }
    }

    #[test]
    fn index_preserves_heading_order_and_exact_source_revision() {
        let document = document(7, "Introduction");
        let index = DocumentHeadingIndex::build(&document).unwrap();
        assert_eq!(index.source(), &document.source);
        assert_eq!(
            index.document_ir_sha256(),
            document.digest().unwrap().as_str()
        );
        assert_eq!(
            index.headings(),
            &[
                DocumentHeading {
                    block_id: "h-intro".into(),
                    level: 1,
                    text: "Introduction".into(),
                },
                DocumentHeading {
                    block_id: "h-details".into(),
                    level: 2,
                    text: "Details".into(),
                },
            ]
        );
        assert_eq!(
            index.heading(&document.source, "h-details"),
            Some(&index.headings()[1])
        );
        assert_eq!(index.heading(&document.source, "p-intro"), None);
    }

    #[test]
    fn indexes_from_different_revisions_remain_distinct_and_invalid_ir_is_rejected() {
        let original = DocumentHeadingIndex::build(&document(7, "Introduction")).unwrap();
        let updated = DocumentHeadingIndex::build(&document(8, "Updated introduction")).unwrap();
        assert_eq!(original.source().revision, 7);
        assert_eq!(updated.source().revision, 8);
        assert_ne!(original.document_ir_sha256(), updated.document_ir_sha256());
        assert_eq!(
            original.heading(original.source(), "h-intro").unwrap().text,
            "Introduction"
        );
        assert_eq!(original.heading(updated.source(), "h-intro"), None);

        let mut malformed = document(9, "Malformed");
        malformed.blocks.push(malformed.blocks[0].clone());
        assert_eq!(
            DocumentHeadingIndex::build(&malformed),
            Err(DocumentIrError::Invalid("duplicate block id"))
        );
    }
}
