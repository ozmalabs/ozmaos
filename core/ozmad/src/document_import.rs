//! Read-only adapter from exact OzmaFS item revisions to Document IR.
//!
//! Callers must obtain `ItemValue` through the normal authorized provider
//! path. This module never derives or grants read authority and never writes
//! the imported projection back to storage.

use crate::document_docx::{self, DocxCodecError};
use crate::document_ir::{DocumentIr, DocumentSource};
use crate::document_odt::{self, OdtCodecError};
use crate::ozmafs::ItemValue;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentImportFormat {
    OdtV1,
    DocxSubsetV1,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocumentImportError {
    InvalidSourceBinding,
    Odt(OdtCodecError),
    Docx(DocxCodecError),
}

impl std::fmt::Display for DocumentImportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidSourceBinding => f.write_str("invalid document source revision binding"),
            Self::Odt(error) => error.fmt(f),
            Self::Docx(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for DocumentImportError {}

impl From<OdtCodecError> for DocumentImportError {
    fn from(value: OdtCodecError) -> Self {
        Self::Odt(value)
    }
}

impl From<DocxCodecError> for DocumentImportError {
    fn from(value: DocxCodecError) -> Self {
        Self::Docx(value)
    }
}

/// Import bytes returned by a provider read for one exact source item revision.
///
/// `provider` and `item_id` must come from trusted provider/session context;
/// `value` must be the result of an authorization-checked read at
/// `expected_revision`. The adapter checks the returned revision and digest
/// before invoking a format-specific importer, which binds the same values
/// into `DocumentIr::source`.
pub fn import_item_revision(
    format: DocumentImportFormat,
    provider: &str,
    item_id: &str,
    expected_revision: u64,
    value: ItemValue,
) -> Result<DocumentIr, DocumentImportError> {
    if expected_revision == 0 || value.revision != expected_revision {
        return Err(DocumentImportError::InvalidSourceBinding);
    }
    let actual_digest = format!("{:x}", Sha256::digest(&value.bytes));
    if value.digest != actual_digest {
        return Err(DocumentImportError::InvalidSourceBinding);
    }
    let source = DocumentSource {
        provider: provider.to_owned(),
        item_id: item_id.to_owned(),
        revision: value.revision,
        source_sha256: actual_digest,
    };
    match format {
        DocumentImportFormat::OdtV1 => Ok(document_odt::import_subset(&value.bytes, source)?),
        DocumentImportFormat::DocxSubsetV1 => {
            Ok(document_docx::import_subset(&value.bytes, source)?)
        }
    }
}
