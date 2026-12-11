//! Restricted deterministic ODT codec for the Document IR v1 subset.
//!
//! The generated package is a small, explicit OpenDocument text dialect. It
//! embeds canonical IR as private metadata and renders headings, paragraphs,
//! and rectangular tables. Decode accepts only this package shape so unsupported
//! native document features cannot be silently dropped.

use crate::document_ir::{DocumentBlock, DocumentIr, DocumentIrError};
use std::io::{Cursor, Read, Write};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

pub const MAX_ODT_BYTES: usize = 8 * 1024 * 1024;
const MAX_XML_BYTES: usize = 6 * 1024 * 1024;
const MAX_EXPANDED_BYTES: usize = 8 * 1024 * 1024;
const MIMETYPE: &str = "mimetype";
const CONTENT: &str = "content.xml";
const MANIFEST: &str = "META-INF/manifest.xml";
const ODT_MIMETYPE: &str = "application/vnd.oasis.opendocument.text";
const MANIFEST_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.3"><manifest:file-entry manifest:full-path="/" manifest:version="1.3" manifest:media-type="application/vnd.oasis.opendocument.text"/><manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/></manifest:manifest>"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OdtCodecError {
    Invalid(&'static str),
    TooLarge,
    Ir(DocumentIrError),
    Zip(String),
}

impl std::fmt::Display for OdtCodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(field) => write!(f, "invalid restricted ODT {field}"),
            Self::TooLarge => f.write_str("restricted ODT exceeds its byte limit"),
            Self::Ir(error) => error.fmt(f),
            Self::Zip(error) => write!(f, "invalid ODT ZIP package: {error}"),
        }
    }
}

impl std::error::Error for OdtCodecError {}

impl From<DocumentIrError> for OdtCodecError {
    fn from(value: DocumentIrError) -> Self {
        Self::Ir(value)
    }
}

impl From<zip::result::ZipError> for OdtCodecError {
    fn from(value: zip::result::ZipError) -> Self {
        Self::Zip(value.to_string())
    }
}

/// Encode a validated IR value as a deterministic restricted ODT package.
pub fn encode(document: &DocumentIr) -> Result<Vec<u8>, OdtCodecError> {
    let ir = document.canonical_bytes()?;
    let content = render_content(document, &hex(&ir));
    if content.len() > MAX_XML_BYTES {
        return Err(OdtCodecError::TooLarge);
    }

    let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
    // ODF requires the mimetype as the first, uncompressed package member.
    let stored = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .unix_permissions(0o644);
    archive.start_file(MIMETYPE, stored)?;
    archive
        .write_all(ODT_MIMETYPE.as_bytes())
        .map_err(|_| OdtCodecError::Invalid("ZIP output"))?;
    let compressed = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .unix_permissions(0o644);
    for (name, bytes) in [
        (CONTENT, content.as_bytes()),
        (MANIFEST, MANIFEST_XML.as_bytes()),
    ] {
        archive.start_file(name, compressed)?;
        archive
            .write_all(bytes)
            .map_err(|_| OdtCodecError::Invalid("ZIP output"))?;
    }
    let bytes = archive.finish()?.into_inner();
    if bytes.len() > MAX_ODT_BYTES {
        return Err(OdtCodecError::TooLarge);
    }
    Ok(bytes)
}

/// Decode exactly the generated package dialect, preserving source provenance.
pub fn decode(input: &[u8]) -> Result<DocumentIr, OdtCodecError> {
    if input.len() > MAX_ODT_BYTES {
        return Err(OdtCodecError::TooLarge);
    }
    let mut archive = ZipArchive::new(Cursor::new(input))?;
    if archive.len() != 3 {
        return Err(OdtCodecError::Invalid("package part count"));
    }
    let mut expanded = 0usize;
    let mut contents = Vec::new();
    let expected = [MIMETYPE, CONTENT, MANIFEST];
    for (index, expected_name) in expected.iter().enumerate() {
        let part = archive.by_index(index)?;
        if part.name() != *expected_name {
            return Err(OdtCodecError::Invalid("package part order"));
        }
        let compression = part.compression();
        let declared = usize::try_from(part.size()).map_err(|_| OdtCodecError::TooLarge)?;
        expanded = expanded
            .checked_add(declared)
            .ok_or(OdtCodecError::TooLarge)?;
        if expanded > MAX_EXPANDED_BYTES || declared > MAX_XML_BYTES {
            return Err(OdtCodecError::TooLarge);
        }
        let mut bytes = Vec::with_capacity(declared);
        part.take((MAX_XML_BYTES as u64) + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| OdtCodecError::Invalid("package read"))?;
        if bytes.len() != declared {
            return Err(OdtCodecError::Invalid("package member size"));
        }
        match *expected_name {
            MIMETYPE
                if bytes != ODT_MIMETYPE.as_bytes() || compression != CompressionMethod::Stored =>
            {
                return Err(OdtCodecError::Invalid("mimetype"))
            }
            CONTENT => contents = bytes,
            MANIFEST if bytes != MANIFEST_XML.as_bytes() => {
                return Err(OdtCodecError::Invalid("manifest"))
            }
            _ => {}
        }
    }
    let content =
        std::str::from_utf8(&contents).map_err(|_| OdtCodecError::Invalid("content encoding"))?;
    let marker = "ozma:ir-json-hex=\"";
    let start = content
        .find(marker)
        .ok_or(OdtCodecError::Invalid("embedded IR"))?
        + marker.len();
    let end = content[start..]
        .find('"')
        .ok_or(OdtCodecError::Invalid("embedded IR"))?
        + start;
    let ir_bytes = unhex(&content[start..end])?;
    let document: DocumentIr = serde_json::from_slice(&ir_bytes)
        .map_err(|_| OdtCodecError::Invalid("embedded IR JSON"))?;
    document.validate()?;
    if document.canonical_bytes()? != ir_bytes
        || render_content(&document, &hex(&ir_bytes)) != content
    {
        return Err(OdtCodecError::Invalid("noncanonical content"));
    }
    Ok(document)
}

fn render_content(document: &DocumentIr, ir_hex: &str) -> String {
    let mut out = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<office:document-content xmlns:office=\"urn:oasis:names:tc:opendocument:xmlns:office:1.0\" xmlns:text=\"urn:oasis:names:tc:opendocument:xmlns:text:1.0\" xmlns:table=\"urn:oasis:names:tc:opendocument:xmlns:table:1.0\" xmlns:ozma=\"urn:ozma:document-ir:v1\" office:version=\"1.3\" ozma:ir-json-hex=\"{ir_hex}\"><office:body><office:text>");
    for (index, block) in document.blocks.iter().enumerate() {
        match block {
            DocumentBlock::Heading { id, level, text } => out.push_str(&format!(
                "<text:h text:outline-level=\"{level}\" ozma:block-id=\"{}\">{}</text:h>",
                escape(id),
                render_text(text)
            )),
            DocumentBlock::Paragraph { id, text } => out.push_str(&format!(
                "<text:p ozma:block-id=\"{}\">{}</text:p>",
                escape(id),
                render_text(text)
            )),
            DocumentBlock::Table { id, rows } => {
                out.push_str(&format!(
                    "<table:table table:name=\"Table{}\" ozma:block-id=\"{}\">",
                    index + 1,
                    escape(id)
                ));
                for row in rows {
                    out.push_str("<table:table-row>");
                    for cell in row {
                        out.push_str(&format!("<table:table-cell office:value-type=\"string\"><text:p>{}</text:p></table:table-cell>", render_text(cell)));
                    }
                    out.push_str("</table:table-row>");
                }
                out.push_str("</table:table>");
            }
        }
    }
    out.push_str("</office:text></office:body></office:document-content>");
    out
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn render_text(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        match ch {
            '\n' => out.push_str("<text:line-break/>"),
            '\t' => out.push_str("<text:tab/>"),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(value: &str) -> Result<Vec<u8>, OdtCodecError> {
    if value.len() > crate::document_ir::MAX_DOCUMENT_BYTES * 2 {
        return Err(OdtCodecError::Invalid("embedded IR hex"));
    }
    let (pairs, remainder) = value.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(OdtCodecError::Invalid("embedded IR hex"));
    }
    pairs
        .iter()
        .map(|pair| {
            let digit = |b: u8| match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                _ => None,
            };
            Ok(
                (digit(pair[0]).ok_or(OdtCodecError::Invalid("embedded IR hex"))? << 4)
                    | digit(pair[1]).ok_or(OdtCodecError::Invalid("embedded IR hex"))?,
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document_ir::{DocumentSource, DOCUMENT_IR_VERSION};

    fn fixture() -> DocumentIr {
        DocumentIr {
            schema_version: DOCUMENT_IR_VERSION,
            source: DocumentSource {
                provider: "local".into(),
                item_id: "doc".into(),
                revision: 4,
                source_sha256: "a".repeat(64),
            },
            blocks: vec![
                DocumentBlock::Heading {
                    id: "h1".into(),
                    level: 2,
                    text: "A <heading> & title".into(),
                },
                DocumentBlock::Paragraph {
                    id: "p1".into(),
                    text: "Line one\nline two".into(),
                },
                DocumentBlock::Table {
                    id: "t1".into(),
                    rows: vec![vec!["a".into(), "b".into()], vec!["c".into(), "d".into()]],
                },
            ],
        }
    }

    #[test]
    fn odt_roundtrip_is_deterministic_and_preserves_source_and_blocks() {
        let document = fixture();
        let first = encode(&document).unwrap();
        assert_eq!(first, encode(&document).unwrap());
        assert_eq!(decode(&first).unwrap(), document);
    }

    #[test]
    fn odt_decode_rejects_changed_content_and_extra_parts() {
        let bytes = encode(&fixture()).unwrap();
        let mut archive = ZipArchive::new(Cursor::new(bytes)).unwrap();
        let mut content = String::new();
        archive
            .by_name(CONTENT)
            .unwrap()
            .read_to_string(&mut content)
            .unwrap();
        let changed = content.replace("A &lt;heading&gt; &amp; title", "changed");
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        writer.start_file(MIMETYPE, stored).unwrap();
        writer.write_all(ODT_MIMETYPE.as_bytes()).unwrap();
        let deflated = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (name, data) in [
            (CONTENT, changed.as_bytes()),
            (MANIFEST, MANIFEST_XML.as_bytes()),
            ("extra", b"x".as_slice()),
        ] {
            writer.start_file(name, deflated).unwrap();
            writer.write_all(data).unwrap();
        }
        assert!(decode(&writer.finish().unwrap().into_inner()).is_err());
    }
}
