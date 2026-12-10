//! Bounded, content-free loss reports for conversions between Document IR values.
//!
//! The report compares stable block IDs and per-block canonical digests. It
//! records which blocks were preserved, changed, removed, or added without
//! copying document text into the report.

use crate::document_ir::{DocumentBlock, DocumentIr, DocumentIrError, MAX_BLOCKS};
use serde::Serialize;
use sha2::Digest;
use std::collections::BTreeMap;

const MAX_LOSS_REPORT_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocumentLossError {
    Ir(DocumentIrError),
    Encoding,
    TooLarge,
}

impl std::fmt::Display for DocumentLossError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ir(error) => error.fmt(f),
            Self::Encoding => f.write_str("document loss report encoding failed"),
            Self::TooLarge => f.write_str("document loss report exceeds its byte limit"),
        }
    }
}

impl std::error::Error for DocumentLossError {}

impl From<DocumentIrError> for DocumentLossError {
    fn from(value: DocumentIrError) -> Self {
        Self::Ir(value)
    }
}

/// A deterministic comparison of two bounded IR projections.
///
/// IDs are sorted and text is omitted. A changed block appears in
/// `changed_block_ids`, not in both preserved and missing lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DocumentLossReport {
    pub source_ir_sha256: String,
    pub converted_ir_sha256: String,
    pub provenance_preserved: bool,
    /// Whether blocks shared by both projections retain their relative order.
    pub order_preserved: bool,
    pub preserved_block_ids: Vec<String>,
    pub changed_block_ids: Vec<String>,
    pub missing_block_ids: Vec<String>,
    pub added_block_ids: Vec<String>,
}

impl DocumentLossReport {
    pub fn compare(source: &DocumentIr, converted: &DocumentIr) -> Result<Self, DocumentLossError> {
        source.validate()?;
        converted.validate()?;
        let source_blocks = block_digests(&source.blocks)?;
        let converted_blocks = block_digests(&converted.blocks)?;
        let source_order = common_block_order(&source.blocks, &converted_blocks);
        let converted_order = common_block_order(&converted.blocks, &source_blocks);

        let mut preserved_block_ids = Vec::new();
        let mut changed_block_ids = Vec::new();
        let mut missing_block_ids = Vec::new();
        let mut added_block_ids = Vec::new();

        for (id, digest) in &source_blocks {
            match converted_blocks.get(id) {
                Some(converted_digest) if converted_digest == digest => {
                    preserved_block_ids.push(id.clone());
                }
                Some(_) => changed_block_ids.push(id.clone()),
                None => missing_block_ids.push(id.clone()),
            }
        }
        for id in converted_blocks.keys() {
            if !source_blocks.contains_key(id) {
                added_block_ids.push(id.clone());
            }
        }

        Ok(Self {
            source_ir_sha256: source.digest()?,
            converted_ir_sha256: converted.digest()?,
            provenance_preserved: source.source == converted.source,
            order_preserved: source_order == converted_order,
            preserved_block_ids,
            changed_block_ids,
            missing_block_ids,
            added_block_ids,
        })
    }

    /// Serialize report fields in a deterministic order without source text.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, DocumentLossError> {
        let bytes = serde_json::to_vec(self).map_err(|_| DocumentLossError::Encoding)?;
        if bytes.len() > MAX_LOSS_REPORT_BYTES {
            return Err(DocumentLossError::TooLarge);
        }
        Ok(bytes)
    }
}

fn common_block_order(blocks: &[DocumentBlock], other: &BTreeMap<String, String>) -> Vec<String> {
    blocks
        .iter()
        .filter_map(|block| {
            let id = match block {
                DocumentBlock::Heading { id, .. }
                | DocumentBlock::Paragraph { id, .. }
                | DocumentBlock::Table { id, .. } => id,
            };
            other.contains_key(id).then(|| id.clone())
        })
        .collect()
}

fn block_digests(blocks: &[DocumentBlock]) -> Result<BTreeMap<String, String>, DocumentLossError> {
    if blocks.len() > MAX_BLOCKS {
        return Err(DocumentLossError::Ir(DocumentIrError::Invalid(
            "block count",
        )));
    }
    blocks
        .iter()
        .map(|block| {
            let id = match block {
                DocumentBlock::Heading { id, .. }
                | DocumentBlock::Paragraph { id, .. }
                | DocumentBlock::Table { id, .. } => id,
            };
            let bytes = serde_json::to_vec(block).map_err(|_| DocumentLossError::Encoding)?;
            let digest = format!("{:x}", sha2::Sha256::digest(bytes));
            Ok((id.clone(), digest))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document_ir::{DocumentSource, DOCUMENT_IR_VERSION};

    fn document(blocks: Vec<DocumentBlock>) -> DocumentIr {
        DocumentIr {
            schema_version: DOCUMENT_IR_VERSION,
            source: DocumentSource {
                provider: "ozmafs".into(),
                item_id: "doc-loss".into(),
                revision: 3,
                source_sha256: "c".repeat(64),
            },
            blocks,
        }
    }

    fn paragraph(id: &str, text: &str) -> DocumentBlock {
        DocumentBlock::Paragraph {
            id: id.into(),
            text: text.into(),
        }
    }

    #[test]
    fn exact_roundtrip_reports_preserved_blocks_and_source_without_text() {
        let source = document(vec![
            paragraph("a", "private text"),
            paragraph("b", "also private"),
        ]);
        let report = DocumentLossReport::compare(&source, &source).unwrap();
        assert!(report.provenance_preserved);
        assert_eq!(report.preserved_block_ids, ["a", "b"]);
        assert!(report.changed_block_ids.is_empty());
        let bytes = report.canonical_bytes().unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(!text.contains("private text"));
        assert!(!text.contains("also private"));
    }

    #[test]
    fn reports_changed_missing_and_added_blocks_deterministically() {
        let source = document(vec![
            paragraph("changed", "before"),
            paragraph("removed", "gone"),
        ]);
        let converted = document(vec![
            paragraph("changed", "after"),
            paragraph("added", "new"),
        ]);
        let report = DocumentLossReport::compare(&source, &converted).unwrap();
        assert_eq!(report.changed_block_ids, ["changed"]);
        assert_eq!(report.missing_block_ids, ["removed"]);
        assert_eq!(report.added_block_ids, ["added"]);
        assert!(report.preserved_block_ids.is_empty());
        assert_eq!(
            report.canonical_bytes().unwrap(),
            DocumentLossReport::compare(&source, &converted)
                .unwrap()
                .canonical_bytes()
                .unwrap()
        );
    }

    #[test]
    fn reports_reordered_unchanged_blocks() {
        let source = document(vec![paragraph("a", "one"), paragraph("b", "two")]);
        let converted = document(vec![paragraph("b", "two"), paragraph("a", "one")]);
        let report = DocumentLossReport::compare(&source, &converted).unwrap();
        assert_eq!(report.preserved_block_ids, ["a", "b"]);
        assert!(!report.order_preserved);

        let insertion = document(vec![
            paragraph("a", "one"),
            paragraph("new", "extra"),
            paragraph("b", "two"),
        ]);
        assert!(
            DocumentLossReport::compare(&source, &insertion)
                .unwrap()
                .order_preserved
        );
    }

    #[test]
    fn reports_source_provenance_change_and_rejects_invalid_input() {
        let source = document(vec![paragraph("a", "text")]);
        let mut converted = source.clone();
        converted.source.revision += 1;
        let report = DocumentLossReport::compare(&source, &converted).unwrap();
        assert!(!report.provenance_preserved);
        converted.schema_version = DOCUMENT_IR_VERSION + 1;
        assert!(DocumentLossReport::compare(&source, &converted).is_err());
    }

    #[test]
    fn report_serialization_has_an_explicit_bound() {
        let report = DocumentLossReport {
            source_ir_sha256: "a".repeat(64),
            converted_ir_sha256: "b".repeat(64),
            provenance_preserved: true,
            order_preserved: true,
            preserved_block_ids: vec!["x".repeat(MAX_LOSS_REPORT_BYTES)],
            changed_block_ids: Vec::new(),
            missing_block_ids: Vec::new(),
            added_block_ids: Vec::new(),
        };
        assert_eq!(report.canonical_bytes(), Err(DocumentLossError::TooLarge));
    }
}
