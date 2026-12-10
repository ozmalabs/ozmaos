//! Bounded, versioned structured document projection.
//!
//! This is an intermediate representation only. A source item and revision
//! are carried explicitly; this module provides no codec, editor, or index.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub const DOCUMENT_IR_VERSION: u16 = 1;
pub const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;
pub const MAX_BLOCKS: usize = 4096;
pub const MAX_BLOCK_ID_BYTES: usize = 128;
pub const MAX_SOURCE_ID_BYTES: usize = 128;
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
pub const MAX_TABLE_ROWS: usize = 4096;
pub const MAX_TABLE_COLUMNS: usize = 128;
pub const MAX_TABLE_CELLS: usize = 65_536;
const MAX_AGGREGATE_STRING_BYTES: usize = MAX_DOCUMENT_BYTES / 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocumentIrError {
    Invalid(&'static str),
    TooLarge,
}

impl std::fmt::Display for DocumentIrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(field) => write!(f, "invalid document IR {field}"),
            Self::TooLarge => f.write_str("document IR exceeds its byte limit"),
        }
    }
}

impl std::error::Error for DocumentIrError {}

/// Stable provenance for the source record from which this projection came.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentSource {
    pub provider: String,
    pub item_id: String,
    pub revision: u64,
    pub source_sha256: String,
}

/// Version 1 supports headings, plain text paragraphs, and rectangular tables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DocumentBlock {
    Heading { id: String, level: u8, text: String },
    Paragraph { id: String, text: String },
    Table { id: String, rows: Vec<Vec<String>> },
}

impl DocumentBlock {
    fn id(&self) -> &str {
        match self {
            Self::Heading { id, .. } | Self::Paragraph { id, .. } | Self::Table { id, .. } => id,
        }
    }
}

/// A structured projection bound to one immutable source revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentIr {
    pub schema_version: u16,
    pub source: DocumentSource,
    pub blocks: Vec<DocumentBlock>,
}

impl DocumentIr {
    pub fn validate(&self) -> Result<(), DocumentIrError> {
        if self.schema_version != DOCUMENT_IR_VERSION {
            return Err(DocumentIrError::Invalid("schema_version"));
        }
        validate_identifier(&self.source.provider, MAX_SOURCE_ID_BYTES, "provider")?;
        validate_identifier(&self.source.item_id, MAX_SOURCE_ID_BYTES, "source item_id")?;
        if self.source.revision == 0 {
            return Err(DocumentIrError::Invalid("source revision"));
        }
        validate_digest(&self.source.source_sha256)?;
        if self.blocks.len() > MAX_BLOCKS {
            return Err(DocumentIrError::Invalid("block count"));
        }
        let mut aggregate_strings = self
            .source
            .provider
            .len()
            .checked_add(self.source.item_id.len())
            .and_then(|size| size.checked_add(self.source.source_sha256.len()))
            .ok_or(DocumentIrError::TooLarge)?;
        let mut ids = BTreeSet::new();
        let mut cells = 0usize;
        for block in &self.blocks {
            validate_identifier(block.id(), MAX_BLOCK_ID_BYTES, "block id")?;
            aggregate_strings = add_string_bytes(aggregate_strings, block.id())?;
            if !ids.insert(block.id()) {
                return Err(DocumentIrError::Invalid("duplicate block id"));
            }
            match block {
                DocumentBlock::Heading { level, text, .. } => {
                    if !(1..=6).contains(level) {
                        return Err(DocumentIrError::Invalid("heading level"));
                    }
                    validate_text(text)?;
                    aggregate_strings = add_string_bytes(aggregate_strings, text)?;
                }
                DocumentBlock::Paragraph { text, .. } => {
                    validate_text(text)?;
                    aggregate_strings = add_string_bytes(aggregate_strings, text)?;
                }
                DocumentBlock::Table { rows, .. } => {
                    if rows.is_empty() || rows.len() > MAX_TABLE_ROWS {
                        return Err(DocumentIrError::Invalid("table row count"));
                    }
                    let columns = rows[0].len();
                    if columns == 0 || columns > MAX_TABLE_COLUMNS {
                        return Err(DocumentIrError::Invalid("table column count"));
                    }
                    cells = cells
                        .checked_add(rows.len().saturating_mul(columns))
                        .ok_or(DocumentIrError::Invalid("table cell count"))?;
                    if cells > MAX_TABLE_CELLS {
                        return Err(DocumentIrError::Invalid("table cell count"));
                    }
                    for row in rows {
                        if row.len() != columns {
                            return Err(DocumentIrError::Invalid("nonrectangular table"));
                        }
                        for text in row {
                            validate_text(text)?;
                            aggregate_strings = add_string_bytes(aggregate_strings, text)?;
                        }
                    }
                }
            }
            if aggregate_strings > MAX_AGGREGATE_STRING_BYTES {
                return Err(DocumentIrError::TooLarge);
            }
        }
        Ok(())
    }

    /// Serialize the validated IR using the fixed v1 struct/enum field order.
    /// V1 contains only strings, arrays, and bounded integers, so this byte
    /// sequence is the canonical digest input for this representation.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, DocumentIrError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| DocumentIrError::Invalid("encoding"))?;
        if bytes.len() > MAX_DOCUMENT_BYTES {
            return Err(DocumentIrError::TooLarge);
        }
        Ok(bytes)
    }

    pub fn digest(&self) -> Result<String, DocumentIrError> {
        let bytes = self.canonical_bytes()?;
        Ok(format!("{:x}", Sha256::digest(bytes)))
    }
}

fn validate_identifier(
    value: &str,
    limit: usize,
    field: &'static str,
) -> Result<(), DocumentIrError> {
    if value.is_empty()
        || value.len() > limit
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
    {
        return Err(DocumentIrError::Invalid(field));
    }
    Ok(())
}

fn validate_text(text: &str) -> Result<(), DocumentIrError> {
    if text.len() > MAX_TEXT_BYTES
        || text
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\t'))
    {
        return Err(DocumentIrError::Invalid("text"));
    }
    Ok(())
}

fn add_string_bytes(total: usize, value: &str) -> Result<usize, DocumentIrError> {
    let next = total
        .checked_add(value.len())
        .ok_or(DocumentIrError::TooLarge)?;
    if next > MAX_AGGREGATE_STRING_BYTES {
        return Err(DocumentIrError::TooLarge);
    }
    Ok(next)
}

fn validate_digest(value: &str) -> Result<(), DocumentIrError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(DocumentIrError::Invalid("source digest"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn sample() -> DocumentIr {
        DocumentIr {
            schema_version: DOCUMENT_IR_VERSION,
            source: DocumentSource {
                provider: "ozmafs".into(),
                item_id: "doc-1".into(),
                revision: 7,
                source_sha256: "a".repeat(64),
            },
            blocks: vec![
                DocumentBlock::Heading {
                    id: "heading-1".into(),
                    level: 1,
                    text: "Release notes".into(),
                },
                DocumentBlock::Paragraph {
                    id: "paragraph-1".into(),
                    text: "Stable text".into(),
                },
                DocumentBlock::Table {
                    id: "table-1".into(),
                    rows: vec![
                        vec!["Name".into(), "Value".into()],
                        vec!["mode".into(), "safe".into()],
                    ],
                },
            ],
        }
    }

    #[test]
    fn shared_vector_matches_canonical_bytes_digest_and_source_revision() {
        let vector: Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/document-ir-v1.json"
        ))
        .unwrap();
        let document: DocumentIr = serde_json::from_value(vector["document"].clone()).unwrap();
        document.validate().unwrap();
        assert_eq!(document, sample());
        let bytes = document.canonical_bytes().unwrap();
        assert_eq!(bytes, vector["canonical_json"].as_str().unwrap().as_bytes());
        assert_eq!(
            document.digest().unwrap(),
            vector["sha256"].as_str().unwrap()
        );
        assert_eq!(document.source.revision, 7);
        assert_eq!(document.source.source_sha256, "a".repeat(64));
    }

    #[test]
    fn validation_rejects_duplicate_ids_bad_heading_ragged_tables_and_controls() {
        let mut doc = sample();
        doc.blocks.push(doc.blocks[0].clone());
        assert_eq!(
            doc.validate(),
            Err(DocumentIrError::Invalid("duplicate block id"))
        );

        let mut doc = sample();
        if let DocumentBlock::Heading { level, .. } = &mut doc.blocks[0] {
            *level = 7;
        }
        assert_eq!(
            doc.validate(),
            Err(DocumentIrError::Invalid("heading level"))
        );

        let mut doc = sample();
        if let DocumentBlock::Table { rows, .. } = &mut doc.blocks[2] {
            rows[1].pop();
        }
        assert_eq!(
            doc.validate(),
            Err(DocumentIrError::Invalid("nonrectangular table"))
        );

        let mut doc = sample();
        if let DocumentBlock::Paragraph { text, .. } = &mut doc.blocks[1] {
            text.push('\u{0000}');
        }
        assert_eq!(doc.validate(), Err(DocumentIrError::Invalid("text")));
    }

    #[test]
    fn canonical_encoding_is_bounded_and_unknown_fields_are_rejected() {
        let mut doc = sample();
        if let DocumentBlock::Paragraph { text, .. } = &mut doc.blocks[1] {
            *text = "x".repeat(MAX_TEXT_BYTES);
        }
        doc.blocks.push(DocumentBlock::Paragraph {
            id: "paragraph-2".into(),
            text: "y".repeat(MAX_TEXT_BYTES),
        });
        assert_eq!(doc.canonical_bytes(), Err(DocumentIrError::TooLarge));

        let json = r#"{"schema_version":1,"source":{"provider":"ozmafs","item_id":"doc-1","revision":7,"source_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","extra":true},"blocks":[]}"#;
        assert!(serde_json::from_str::<DocumentIr>(json).is_err());
    }
}
