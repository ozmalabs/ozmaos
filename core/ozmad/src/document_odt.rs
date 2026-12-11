//! Restricted deterministic ODT codec for the Document IR v1 subset.
//!
//! The generated package is a small, explicit OpenDocument text dialect. It
//! embeds canonical IR as private metadata and renders headings, paragraphs,
//! and rectangular tables. Decode accepts only this package shape so unsupported
//! native document features cannot be silently dropped.

use crate::document_ir::{
    DocumentBlock, DocumentIr, DocumentIrError, DocumentSource, DOCUMENT_IR_VERSION, MAX_BLOCKS,
};
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use sha2::{Digest, Sha256};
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

/// Import a plain heading/paragraph/table subset from a minimal external ODT.
/// The source identity is supplied by the trusted caller and the digest must
/// match the complete input package. Unsupported package parts and XML
/// constructs are rejected rather than discarded.
pub fn import_subset(
    input: &[u8],
    mut source: DocumentSource,
) -> Result<DocumentIr, OdtCodecError> {
    if input.len() > MAX_ODT_BYTES {
        return Err(OdtCodecError::TooLarge);
    }
    let digest = format!("{:x}", Sha256::digest(input));
    if source.source_sha256 != digest {
        return Err(OdtCodecError::Invalid("source digest"));
    }
    let mut archive = ZipArchive::new(Cursor::new(input))?;
    if archive.len() != 3 {
        return Err(OdtCodecError::Invalid("external package part count"));
    }
    let mut seen = Vec::new();
    let mut expanded = 0usize;
    let mut mimetype = None;
    let mut content = None;
    let mut manifest = None;
    for index in 0..archive.len() {
        let mut part = archive.by_index(index)?;
        let name = part.name().to_owned();
        let size = usize::try_from(part.size()).map_err(|_| OdtCodecError::TooLarge)?;
        if ![MIMETYPE, CONTENT, MANIFEST].contains(&name.as_str())
            || seen.contains(&name)
            || part.is_dir()
            || part
                .unix_mode()
                .is_some_and(|mode| mode & 0o170000 == 0o120000)
            || (index == 0 && name != MIMETYPE)
        {
            return Err(OdtCodecError::Invalid("unsupported package part"));
        }
        if size > MAX_XML_BYTES {
            return Err(OdtCodecError::TooLarge);
        }
        expanded = expanded
            .checked_add(size)
            .filter(|total| *total <= MAX_EXPANDED_BYTES)
            .ok_or(OdtCodecError::TooLarge)?;
        let compression = part.compression();
        let mut bytes = Vec::with_capacity(size);
        part.by_ref()
            .take(MAX_XML_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| OdtCodecError::Invalid("package read"))?;
        if bytes.len() != size || bytes.len() > MAX_XML_BYTES {
            return Err(OdtCodecError::TooLarge);
        }
        match name.as_str() {
            MIMETYPE if index == 0 && compression == CompressionMethod::Stored => {
                mimetype = Some(bytes)
            }
            MIMETYPE => return Err(OdtCodecError::Invalid("mimetype position or compression")),
            CONTENT => content = Some(bytes),
            MANIFEST => manifest = Some(bytes),
            _ => unreachable!(),
        }
        seen.push(name);
    }
    if mimetype.as_deref() != Some(ODT_MIMETYPE.as_bytes()) {
        return Err(OdtCodecError::Invalid("mimetype"));
    }
    // This minimal import profile accepts only the canonical root/content
    // manifest. Other package entries and relationships may carry features we
    // cannot represent in Document IR v1.
    if manifest.as_deref() != Some(MANIFEST_XML.as_bytes()) {
        return Err(OdtCodecError::Invalid("manifest"));
    }
    let xml = content.ok_or(OdtCodecError::Invalid("missing content part"))?;
    let blocks = parse_subset_content(&xml)?;
    source.source_sha256 = digest;
    let document = DocumentIr {
        schema_version: DOCUMENT_IR_VERSION,
        source,
        blocks,
    };
    document.validate()?;
    Ok(document)
}

#[derive(Default)]
struct ImportedParagraph {
    text: String,
    heading_level: Option<u8>,
    in_cell: bool,
}

#[derive(Default)]
struct ImportedCell {
    text: String,
    paragraphs: u8,
}

fn parse_subset_content(xml: &[u8]) -> Result<Vec<DocumentBlock>, OdtCodecError> {
    if xml.len() > MAX_XML_BYTES {
        return Err(OdtCodecError::TooLarge);
    }
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().check_end_names = true;
    let mut buffer = Vec::new();
    let mut stack: Vec<Vec<u8>> = Vec::new();
    let mut blocks = Vec::new();
    let mut paragraph: Option<ImportedParagraph> = None;
    let mut table_rows: Option<Vec<Vec<String>>> = None;
    let mut row: Option<Vec<String>> = None;
    let mut cell: Option<ImportedCell> = None;
    let mut saw_root = false;
    let mut saw_body = false;
    let mut saw_text = false;
    let mut closed_root = false;

    loop {
        let event = reader
            .read_event_into(&mut buffer)
            .map_err(|_| OdtCodecError::Invalid("content XML"))?;
        match event {
            Event::Decl(_) if !saw_root => {}
            Event::Decl(_) => return Err(OdtCodecError::Invalid("XML declaration position")),
            Event::Start(element) => {
                let name = element.name().as_ref().to_vec();
                let parent = stack.last().map(Vec::as_slice);
                if !stack.is_empty() {
                    reject_namespace_declarations(&element)?;
                }
                match name.as_slice() {
                    b"office:document-content" if !saw_root && stack.is_empty() => {
                        validate_content_root(&element, reader.decoder())?;
                        saw_root = true;
                    }
                    b"office:body" if parent == Some(b"office:document-content") && !saw_body => {
                        require_no_attributes(&element, "body attributes")?;
                        saw_body = true;
                    }
                    b"office:text" if parent == Some(b"office:body") && !saw_text => {
                        require_no_attributes(&element, "text attributes")?;
                        saw_text = true;
                    }
                    b"text:p"
                        if parent == Some(b"office:text")
                            || parent == Some(b"table:table-cell") =>
                    {
                        if paragraph.is_some() {
                            return Err(OdtCodecError::Invalid("nested paragraph"));
                        }
                        let in_cell = parent == Some(b"table:table-cell");
                        if in_cell && cell.as_ref().is_none_or(|cell| cell.paragraphs != 0) {
                            return Err(OdtCodecError::Invalid("table cell paragraph count"));
                        }
                        require_no_attributes(&element, "paragraph attributes")?;
                        paragraph = Some(ImportedParagraph {
                            in_cell,
                            ..ImportedParagraph::default()
                        });
                    }
                    b"text:h" if parent == Some(b"office:text") => {
                        if paragraph.is_some() {
                            return Err(OdtCodecError::Invalid("nested paragraph"));
                        }
                        let level = heading_level(&element, reader.decoder())?;
                        paragraph = Some(ImportedParagraph {
                            heading_level: Some(level),
                            ..ImportedParagraph::default()
                        });
                    }
                    b"table:table" if parent == Some(b"office:text") && table_rows.is_none() => {
                        validate_table_attributes(&element, reader.decoder())?;
                        table_rows = Some(Vec::new());
                    }
                    b"table:table-row" if parent == Some(b"table:table") && row.is_none() => {
                        require_no_attributes(&element, "row attributes")?;
                        row = Some(Vec::new());
                    }
                    b"table:table-cell" if parent == Some(b"table:table-row") && cell.is_none() => {
                        validate_cell_attributes(&element, reader.decoder())?;
                        cell = Some(ImportedCell::default());
                    }
                    b"text:line-break" | b"text:tab"
                        if parent
                            .is_some_and(|parent| parent == b"text:p" || parent == b"text:h") =>
                    {
                        return Err(OdtCodecError::Invalid("non-empty break element"));
                    }
                    _ => return Err(OdtCodecError::Invalid("unsupported ODT content")),
                }
                stack.push(name);
            }
            Event::Empty(element) => {
                let name = element.name().as_ref().to_vec();
                let parent = stack.last().map(Vec::as_slice);
                reject_namespace_declarations(&element)?;
                match name.as_slice() {
                    b"text:p" if parent == Some(b"office:text") => {
                        require_no_attributes(&element, "paragraph attributes")?;
                        blocks.push(DocumentBlock::Paragraph {
                            id: stable_block_id(blocks.len()),
                            text: String::new(),
                        });
                    }
                    b"text:p" if parent == Some(b"table:table-cell") => {
                        require_no_attributes(&element, "paragraph attributes")?;
                        let cell = cell.as_mut().ok_or(OdtCodecError::Invalid("cell scope"))?;
                        if cell.paragraphs != 0 {
                            return Err(OdtCodecError::Invalid("table cell paragraph count"));
                        }
                        cell.paragraphs = 1;
                    }
                    b"text:line-break" | b"text:tab"
                        if parent
                            .is_some_and(|parent| parent == b"text:p" || parent == b"text:h") =>
                    {
                        require_no_attributes(&element, "text break attributes")?;
                        append_text_break(
                            &name,
                            paragraph
                                .as_mut()
                                .ok_or(OdtCodecError::Invalid("break scope"))?,
                        )?;
                    }
                    b"text:s"
                        if parent
                            .is_some_and(|parent| parent == b"text:p" || parent == b"text:h") =>
                    {
                        let count = space_count(&element, reader.decoder())?;
                        paragraph
                            .as_mut()
                            .ok_or(OdtCodecError::Invalid("space scope"))?
                            .text
                            .extend(std::iter::repeat_n(' ', count));
                    }
                    _ => return Err(OdtCodecError::Invalid("unsupported empty ODT element")),
                }
            }
            Event::Text(text) => {
                if stack.last().is_some_and(|name| {
                    name.as_slice() == b"text:p" || name.as_slice() == b"text:h"
                }) {
                    let decoded = text
                        .decode()
                        .map_err(|_| OdtCodecError::Invalid("text encoding"))?;
                    let unescaped = quick_xml::escape::unescape(&decoded)
                        .map_err(|_| OdtCodecError::Invalid("text escape"))?;
                    if unescaped.contains("  ") {
                        return Err(OdtCodecError::Invalid("unencoded repeated spaces"));
                    }
                    paragraph
                        .as_mut()
                        .ok_or(OdtCodecError::Invalid("text scope"))?
                        .text
                        .push_str(&unescaped);
                } else if !text.as_ref().iter().all(u8::is_ascii_whitespace) {
                    return Err(OdtCodecError::Invalid("unexpected XML text"));
                }
            }
            Event::GeneralRef(reference)
                if stack.last().is_some_and(|name| {
                    name.as_slice() == b"text:p" || name.as_slice() == b"text:h"
                }) =>
            {
                let value = reference
                    .resolve_char_ref()
                    .map_err(|_| OdtCodecError::Invalid("character reference"))?
                    .or_else(|| match reference.decode().ok()?.as_ref() {
                        "amp" => Some('&'),
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "quot" => Some('"'),
                        "apos" => Some('\''),
                        _ => None,
                    })
                    .ok_or(OdtCodecError::Invalid("named entity"))?;
                paragraph
                    .as_mut()
                    .ok_or(OdtCodecError::Invalid("reference scope"))?
                    .text
                    .push(value);
            }
            Event::End(element) => {
                let name = element.name();
                if stack.last().map(Vec::as_slice) != Some(name.as_ref()) {
                    return Err(OdtCodecError::Invalid("element nesting"));
                }
                match name.as_ref() {
                    b"text:p" | b"text:h" => {
                        let para = paragraph
                            .take()
                            .ok_or(OdtCodecError::Invalid("paragraph state"))?;
                        if para.in_cell {
                            let cell = cell.as_mut().ok_or(OdtCodecError::Invalid("cell state"))?;
                            cell.text = para.text;
                            cell.paragraphs = 1;
                        } else {
                            let id = stable_block_id(blocks.len());
                            blocks.push(match para.heading_level {
                                Some(level) => DocumentBlock::Heading {
                                    id,
                                    level,
                                    text: para.text,
                                },
                                None => DocumentBlock::Paragraph {
                                    id,
                                    text: para.text,
                                },
                            });
                        }
                    }
                    b"table:table-cell" => {
                        let cell = cell.take().ok_or(OdtCodecError::Invalid("cell state"))?;
                        if cell.paragraphs != 1 {
                            return Err(OdtCodecError::Invalid("table cell paragraph"));
                        }
                        row.as_mut()
                            .ok_or(OdtCodecError::Invalid("row state"))?
                            .push(cell.text);
                    }
                    b"table:table-row" => {
                        let row = row.take().ok_or(OdtCodecError::Invalid("row state"))?;
                        if row.is_empty() {
                            return Err(OdtCodecError::Invalid("empty table row"));
                        }
                        table_rows
                            .as_mut()
                            .ok_or(OdtCodecError::Invalid("table state"))?
                            .push(row);
                    }
                    b"table:table" => {
                        let rows = table_rows
                            .take()
                            .ok_or(OdtCodecError::Invalid("table state"))?;
                        blocks.push(DocumentBlock::Table {
                            id: stable_block_id(blocks.len()),
                            rows,
                        });
                    }
                    b"office:document-content" => closed_root = true,
                    _ => {}
                }
                stack.pop();
            }
            Event::Eof => break,
            Event::Comment(_) if stack.is_empty() => {}
            _ => return Err(OdtCodecError::Invalid("unsupported XML event")),
        }
        if blocks.len() > MAX_BLOCKS {
            return Err(OdtCodecError::Invalid("block count"));
        }
        buffer.clear();
    }
    if !saw_root
        || !saw_body
        || !saw_text
        || !closed_root
        || !stack.is_empty()
        || paragraph.is_some()
        || table_rows.is_some()
        || row.is_some()
        || cell.is_some()
    {
        return Err(OdtCodecError::Invalid("incomplete document"));
    }
    Ok(blocks)
}

fn validate_content_root(
    element: &BytesStart<'_>,
    decoder: quick_xml::encoding::Decoder,
) -> Result<(), OdtCodecError> {
    let mut namespaces = [false; 3];
    let mut version = None;
    for attribute in element.attributes().with_checks(true) {
        let attribute = attribute.map_err(|_| OdtCodecError::Invalid("root attribute"))?;
        let value = attribute
            .decode_and_unescape_value(decoder)
            .map_err(|_| OdtCodecError::Invalid("root attribute"))?;
        let slot = match attribute.key.as_ref() {
            b"xmlns:office" if value == "urn:oasis:names:tc:opendocument:xmlns:office:1.0" => {
                Some(0)
            }
            b"xmlns:text" if value == "urn:oasis:names:tc:opendocument:xmlns:text:1.0" => Some(1),
            b"xmlns:table" if value == "urn:oasis:names:tc:opendocument:xmlns:table:1.0" => Some(2),
            b"office:version" if version.is_none() && value == "1.3" => {
                version = Some(value.into_owned());
                None
            }
            _ => return Err(OdtCodecError::Invalid("root namespace or version")),
        };
        if let Some(index) = slot {
            if namespaces[index] {
                return Err(OdtCodecError::Invalid("duplicate namespace"));
            }
            namespaces[index] = true;
        }
    }
    if namespaces.into_iter().all(|present| present) && version.is_some() {
        Ok(())
    } else {
        Err(OdtCodecError::Invalid("required namespace or version"))
    }
}

fn reject_namespace_declarations(element: &BytesStart<'_>) -> Result<(), OdtCodecError> {
    for attribute in element.attributes().with_checks(true) {
        let attribute = attribute.map_err(|_| OdtCodecError::Invalid("attribute"))?;
        if attribute.key.as_ref().starts_with(b"xmlns") {
            return Err(OdtCodecError::Invalid("nested namespace declaration"));
        }
    }
    Ok(())
}

fn require_no_attributes(
    element: &BytesStart<'_>,
    error: &'static str,
) -> Result<(), OdtCodecError> {
    if element.attributes().with_checks(true).next().is_some() {
        Err(OdtCodecError::Invalid(error))
    } else {
        Ok(())
    }
}

fn heading_level(
    element: &BytesStart<'_>,
    decoder: quick_xml::encoding::Decoder,
) -> Result<u8, OdtCodecError> {
    let mut level = None;
    for attribute in element.attributes().with_checks(true) {
        let attribute = attribute.map_err(|_| OdtCodecError::Invalid("heading attribute"))?;
        if attribute.key.as_ref() != b"text:outline-level" || level.is_some() {
            return Err(OdtCodecError::Invalid("heading attribute"));
        }
        let value = attribute
            .decode_and_unescape_value(decoder)
            .map_err(|_| OdtCodecError::Invalid("heading level"))?;
        level = Some(
            value
                .parse::<u8>()
                .map_err(|_| OdtCodecError::Invalid("heading level"))?,
        );
    }
    level
        .filter(|level| (1..=6).contains(level))
        .ok_or(OdtCodecError::Invalid("heading level"))
}

fn validate_table_attributes(
    element: &BytesStart<'_>,
    decoder: quick_xml::encoding::Decoder,
) -> Result<(), OdtCodecError> {
    let mut name = None;
    for attribute in element.attributes().with_checks(true) {
        let attribute = attribute.map_err(|_| OdtCodecError::Invalid("table attribute"))?;
        if attribute.key.as_ref() != b"table:name" || name.is_some() {
            return Err(OdtCodecError::Invalid("table attribute"));
        }
        let value = attribute
            .decode_and_unescape_value(decoder)
            .map_err(|_| OdtCodecError::Invalid("table name"))?;
        if value.is_empty()
            || value.len() > 128
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            return Err(OdtCodecError::Invalid("table name"));
        }
        name = Some(value.into_owned());
    }
    name.map(|_| ()).ok_or(OdtCodecError::Invalid("table name"))
}

fn validate_cell_attributes(
    element: &BytesStart<'_>,
    decoder: quick_xml::encoding::Decoder,
) -> Result<(), OdtCodecError> {
    let mut value_type = None;
    for attribute in element.attributes().with_checks(true) {
        let attribute = attribute.map_err(|_| OdtCodecError::Invalid("cell attribute"))?;
        if attribute.key.as_ref() != b"office:value-type" || value_type.is_some() {
            return Err(OdtCodecError::Invalid("cell attribute"));
        }
        value_type = Some(
            attribute
                .decode_and_unescape_value(decoder)
                .map_err(|_| OdtCodecError::Invalid("cell value type"))?
                .into_owned(),
        );
    }
    if value_type.as_deref() == Some("string") {
        Ok(())
    } else {
        Err(OdtCodecError::Invalid("cell value type"))
    }
}

fn space_count(
    element: &BytesStart<'_>,
    decoder: quick_xml::encoding::Decoder,
) -> Result<usize, OdtCodecError> {
    let mut count = None;
    for attribute in element.attributes().with_checks(true) {
        let attribute = attribute.map_err(|_| OdtCodecError::Invalid("space attribute"))?;
        if attribute.key.as_ref() != b"text:c" || count.is_some() {
            return Err(OdtCodecError::Invalid("space attribute"));
        }
        let value = attribute
            .decode_and_unescape_value(decoder)
            .map_err(|_| OdtCodecError::Invalid("space count"))?;
        count = Some(
            value
                .parse::<usize>()
                .map_err(|_| OdtCodecError::Invalid("space count"))?,
        );
    }
    let count = count.unwrap_or(1);
    if (1..=65_536).contains(&count) {
        Ok(count)
    } else {
        Err(OdtCodecError::Invalid("space count"))
    }
}

fn append_text_break(name: &[u8], paragraph: &mut ImportedParagraph) -> Result<(), OdtCodecError> {
    paragraph.text.push(match name {
        b"text:line-break" => '\n',
        b"text:tab" => '\t',
        _ => return Err(OdtCodecError::Invalid("text break")),
    });
    Ok(())
}

fn stable_block_id(index: usize) -> String {
    format!("odt-block-{index:08}")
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
            ' ' => out.push_str("<text:s/>"),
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

    fn external_package(content: &str, extra_part: bool) -> Vec<u8> {
        let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
        let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        archive.start_file(MIMETYPE, stored).unwrap();
        archive.write_all(ODT_MIMETYPE.as_bytes()).unwrap();
        let deflated = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        archive.start_file(CONTENT, deflated).unwrap();
        archive.write_all(content.as_bytes()).unwrap();
        archive.start_file(MANIFEST, deflated).unwrap();
        archive.write_all(MANIFEST_XML.as_bytes()).unwrap();
        if extra_part {
            archive.start_file("styles.xml", deflated).unwrap();
            archive.write_all(b"<styles/>").unwrap();
        }
        archive.finish().unwrap().into_inner()
    }

    fn imported_source(input: &[u8]) -> DocumentSource {
        DocumentSource {
            provider: "workspace".into(),
            item_id: "incoming.odt".into(),
            revision: 9,
            source_sha256: format!("{:x}", Sha256::digest(input)),
        }
    }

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

    #[test]
    fn external_odt_subset_import_binds_source_and_preserves_plain_content() {
        let content = r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" office:version="1.3"><office:body><office:text><text:h text:outline-level="1">External &amp; heading</text:h><text:p>Line 1<text:s text:c="2"/><text:line-break/><text:tab/>Line 2</text:p><table:table table:name="Grid"><table:table-row><table:table-cell office:value-type="string"><text:p>A</text:p></table:table-cell><table:table-cell office:value-type="string"><text:p>B</text:p></table:table-cell></table:table-row></table:table></office:text></office:body></office:document-content>"#;
        let bytes = external_package(content, false);
        let source = imported_source(&bytes);
        let imported = import_subset(&bytes, source.clone()).unwrap();
        assert_eq!(imported.source, source);
        assert_eq!(
            imported.source.source_sha256,
            format!("{:x}", Sha256::digest(&bytes))
        );
        assert_eq!(
            imported.blocks,
            vec![
                DocumentBlock::Heading {
                    id: "odt-block-00000000".into(),
                    level: 1,
                    text: "External & heading".into()
                },
                DocumentBlock::Paragraph {
                    id: "odt-block-00000001".into(),
                    text: "Line 1  \n\tLine 2".into()
                },
                DocumentBlock::Table {
                    id: "odt-block-00000002".into(),
                    rows: vec![vec!["A".into(), "B".into()]]
                },
            ]
        );

        let mut wrong_digest = source;
        wrong_digest.source_sha256 = "0".repeat(64);
        assert!(matches!(
            import_subset(&bytes, wrong_digest),
            Err(OdtCodecError::Invalid("source digest"))
        ));
    }

    #[test]
    fn external_odt_import_rejects_unsupported_constructs_parts_and_oversize() {
        let content = r#"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" office:version="1.3"><office:body><office:text><text:p><text:span>styled</text:span></text:p></office:text></office:body></office:document-content>"#;
        let bytes = external_package(content, false);
        assert!(import_subset(&bytes, imported_source(&bytes)).is_err());

        let valid_content = r#"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" office:version="1.3"><office:body><office:text><text:p>plain</text:p></office:text></office:body></office:document-content>"#;
        let extra = external_package(valid_content, true);
        assert!(import_subset(&extra, imported_source(&extra)).is_err());
        let ambiguous_spaces =
            external_package(&valid_content.replace("plain", "two  spaces"), false);
        assert!(import_subset(&ambiguous_spaces, imported_source(&ambiguous_spaces)).is_err());
        let expanded_content = format!(
            "<office:document-content xmlns:office=\"urn:oasis:names:tc:opendocument:xmlns:office:1.0\" xmlns:text=\"urn:oasis:names:tc:opendocument:xmlns:text:1.0\" xmlns:table=\"urn:oasis:names:tc:opendocument:xmlns:table:1.0\" office:version=\"1.3\"><office:body><office:text><text:p>{}</text:p></office:text></office:body></office:document-content>",
            "x".repeat(MAX_XML_BYTES)
        );
        let expanded = external_package(&expanded_content, false);
        assert!(matches!(
            import_subset(&expanded, imported_source(&expanded)),
            Err(OdtCodecError::TooLarge)
        ));
        assert!(matches!(
            import_subset(&vec![0; MAX_ODT_BYTES + 1], imported_source(b"")),
            Err(OdtCodecError::TooLarge)
        ));
    }
}
