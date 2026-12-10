//! Restricted deterministic DOCX codec for the Document IR v1 subset.
//!
//! This package format embeds the canonical IR in an ignorable namespace
//! attribute and renders the same headings, paragraphs, and tables in
//! WordprocessingML. Decode accepts only this exact package dialect: edits,
//! unsupported OOXML parts, and native features are rejected rather than
//! silently discarded.

use crate::document_ir::{
    DocumentBlock, DocumentIr, DocumentIrError, DocumentSource, DOCUMENT_IR_VERSION, MAX_BLOCKS,
    MAX_DOCUMENT_BYTES,
};
use quick_xml::events::Event;
use quick_xml::Reader;
use sha2::{Digest, Sha256};
use std::io::{Cursor, Read, Write};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

pub const MAX_DOCX_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_DOCX_XML_BYTES: usize = 6 * 1024 * 1024;
const MAX_DOCX_EXPANDED_BYTES: usize = 8 * 1024 * 1024;
const CONTENT_TYPES: &str = "[Content_Types].xml";
const ROOT_RELS: &str = "_rels/.rels";
const DOCUMENT_XML: &str = "word/document.xml";
const MAX_PACKAGE_PARTS: usize = 3;
const ALLOWED_IMPORT_PARTS: &[&str] = &[CONTENT_TYPES, ROOT_RELS, DOCUMENT_XML];

const CONTENT_TYPES_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#;

const ROOT_RELS_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocxCodecError {
    Invalid(&'static str),
    TooLarge,
    Ir(DocumentIrError),
    Zip(String),
}

impl std::fmt::Display for DocxCodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(field) => write!(f, "invalid restricted DOCX {field}"),
            Self::TooLarge => f.write_str("restricted DOCX exceeds its byte limit"),
            Self::Ir(error) => error.fmt(f),
            Self::Zip(error) => write!(f, "invalid DOCX ZIP package: {error}"),
        }
    }
}

impl std::error::Error for DocxCodecError {}

impl From<DocumentIrError> for DocxCodecError {
    fn from(value: DocumentIrError) -> Self {
        Self::Ir(value)
    }
}

impl From<zip::result::ZipError> for DocxCodecError {
    fn from(value: zip::result::ZipError) -> Self {
        Self::Zip(value.to_string())
    }
}

/// Encode a validated IR value into a deterministic restricted DOCX package.
pub fn encode(document: &DocumentIr) -> Result<Vec<u8>, DocxCodecError> {
    let ir = document.canonical_bytes()?;
    let document_xml = render_document(document, &hex(&ir));
    if document_xml.len() > MAX_DOCX_XML_BYTES {
        return Err(DocxCodecError::TooLarge);
    }

    let cursor = Cursor::new(Vec::new());
    let mut archive = ZipWriter::new(cursor);
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .unix_permissions(0o644);
    for (name, bytes) in [
        (CONTENT_TYPES, CONTENT_TYPES_XML.as_bytes()),
        (ROOT_RELS, ROOT_RELS_XML.as_bytes()),
        (DOCUMENT_XML, document_xml.as_bytes()),
    ] {
        archive.start_file(name, options)?;
        archive
            .write_all(bytes)
            .map_err(|_| DocxCodecError::Invalid("ZIP output"))?;
    }
    let bytes = archive.finish()?.into_inner();
    if bytes.len() > MAX_DOCX_BYTES {
        return Err(DocxCodecError::TooLarge);
    }
    Ok(bytes)
}

/// Decode only the canonical package dialect produced by [`encode`].
///
/// The ZIP directory, part count, part names, and expanded XML sizes are
/// bounded before materializing the XML. The embedded canonical IR is
/// revalidated, and the complete document XML must exactly match a fresh
/// render. This intentionally rejects general Word documents and unsupported
/// content such as comments, tracked changes, fields, images, and formatting.
pub fn decode(input: &[u8]) -> Result<DocumentIr, DocxCodecError> {
    if input.len() > MAX_DOCX_BYTES {
        return Err(DocxCodecError::TooLarge);
    }
    let mut archive = ZipArchive::new(Cursor::new(input))?;
    if archive.len() != 3 {
        return Err(DocxCodecError::Invalid("package part count"));
    }
    let mut names = Vec::with_capacity(archive.len());
    let mut expanded_bytes = 0usize;
    for index in 0..archive.len() {
        let file = archive.by_index(index)?;
        let name = file.name().to_owned();
        let part_size = usize::try_from(file.size()).map_err(|_| DocxCodecError::TooLarge)?;
        if ![CONTENT_TYPES, ROOT_RELS, DOCUMENT_XML].contains(&name.as_str())
            || names.contains(&name)
            || file.is_dir()
            || file
                .unix_mode()
                .is_some_and(|mode| mode & 0o170000 == 0o120000)
            || part_size > MAX_DOCX_XML_BYTES
        {
            return Err(DocxCodecError::Invalid("package part"));
        }
        expanded_bytes = expanded_bytes
            .checked_add(part_size)
            .filter(|total| *total <= MAX_DOCX_EXPANDED_BYTES)
            .ok_or(DocxCodecError::TooLarge)?;
        names.push(name);
    }
    if !names.iter().any(|name| name == CONTENT_TYPES)
        || !names.iter().any(|name| name == ROOT_RELS)
        || !names.iter().any(|name| name == DOCUMENT_XML)
    {
        return Err(DocxCodecError::Invalid("required package part"));
    }

    let content_types = read_part(&mut archive, CONTENT_TYPES)?;
    let root_rels = read_part(&mut archive, ROOT_RELS)?;
    let document_xml = read_part(&mut archive, DOCUMENT_XML)?;
    if content_types != CONTENT_TYPES_XML.as_bytes() || root_rels != ROOT_RELS_XML.as_bytes() {
        return Err(DocxCodecError::Invalid("package metadata"));
    }
    let document = parse_document_ir(&document_xml)?;
    let rendered = render_document(&document, &hex(&document.canonical_bytes()?));
    if rendered.as_bytes() != document_xml {
        return Err(DocxCodecError::Invalid("noncanonical document XML"));
    }
    Ok(document)
}

/// Import the plain heading/paragraph/table subset from an ordinary DOCX.
///
/// `source` is supplied by the caller's trusted provider binding. Its digest
/// must equal the exact DOCX input bytes. Block IDs are stable positions within
/// that immutable source revision. Formatting, comments, tracked changes,
/// fields, links, images, lists, and other constructs are rejected.
pub fn import_subset(
    input: &[u8],
    mut source: DocumentSource,
) -> Result<DocumentIr, DocxCodecError> {
    if input.len() > MAX_DOCX_BYTES {
        return Err(DocxCodecError::TooLarge);
    }
    let actual_digest = format!("{:x}", Sha256::digest(input));
    if source.source_sha256 != actual_digest {
        return Err(DocxCodecError::Invalid("source digest"));
    }
    let mut archive = ZipArchive::new(Cursor::new(input))?;
    if archive.is_empty() || archive.len() > MAX_PACKAGE_PARTS {
        return Err(DocxCodecError::Invalid("package part count"));
    }
    let mut seen = Vec::with_capacity(archive.len());
    let mut expanded = 0usize;
    let mut document_xml = None;
    let mut root_relationships = None;
    let mut content_types = None;
    for index in 0..archive.len() {
        let mut file = archive.by_index(index)?;
        let name = file.name().to_owned();
        let size = usize::try_from(file.size()).map_err(|_| DocxCodecError::TooLarge)?;
        if !ALLOWED_IMPORT_PARTS.contains(&name.as_str())
            || seen.contains(&name)
            || file.is_dir()
            || file
                .unix_mode()
                .is_some_and(|mode| mode & 0o170000 == 0o120000)
            || size > MAX_DOCX_XML_BYTES
        {
            return Err(DocxCodecError::Invalid("unsupported package part"));
        }
        expanded = expanded
            .checked_add(size)
            .filter(|total| *total <= MAX_DOCX_EXPANDED_BYTES)
            .ok_or(DocxCodecError::TooLarge)?;
        if name == DOCUMENT_XML || name == ROOT_RELS || name == CONTENT_TYPES {
            let mut bytes = Vec::with_capacity(size);
            file.by_ref()
                .take(MAX_DOCX_XML_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|error| DocxCodecError::Zip(error.to_string()))?;
            if bytes.len() > MAX_DOCX_XML_BYTES || bytes.len() != size {
                return Err(DocxCodecError::TooLarge);
            }
            match name.as_str() {
                DOCUMENT_XML => document_xml = Some(bytes),
                ROOT_RELS => root_relationships = Some(bytes),
                CONTENT_TYPES => content_types = Some(bytes),
                _ => unreachable!(),
            }
        }
        seen.push(name);
    }
    let document_xml = document_xml.ok_or(DocxCodecError::Invalid("missing document part"))?;
    let root_relationships =
        root_relationships.ok_or(DocxCodecError::Invalid("missing package relationships"))?;
    let content_types = content_types.ok_or(DocxCodecError::Invalid("missing content types"))?;
    let root_relationships = std::str::from_utf8(&root_relationships)
        .map_err(|_| DocxCodecError::Invalid("package relationships"))?;
    let content_types = std::str::from_utf8(&content_types)
        .map_err(|_| DocxCodecError::Invalid("content types"))?;
    if root_relationships.as_bytes() != ROOT_RELS_XML.as_bytes()
        || content_types.as_bytes() != CONTENT_TYPES_XML.as_bytes()
    {
        return Err(DocxCodecError::Invalid(
            "package relationships or content types",
        ));
    }
    source.source_sha256 = actual_digest;
    let blocks = parse_subset_document(&document_xml)?;
    let document = DocumentIr {
        schema_version: DOCUMENT_IR_VERSION,
        source,
        blocks,
    };
    document.validate()?;
    Ok(document)
}

fn read_part<R: Read + std::io::Seek>(
    archive: &mut ZipArchive<R>,
    name: &str,
) -> Result<Vec<u8>, DocxCodecError> {
    let file = archive.by_name(name)?;
    let size = usize::try_from(file.size()).map_err(|_| DocxCodecError::TooLarge)?;
    if size > MAX_DOCX_XML_BYTES {
        return Err(DocxCodecError::TooLarge);
    }
    let mut bytes = Vec::with_capacity(size);
    file.take(MAX_DOCX_XML_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| DocxCodecError::Zip(error.to_string()))?;
    if bytes.len() > MAX_DOCX_XML_BYTES || bytes.len() != size {
        return Err(DocxCodecError::TooLarge);
    }
    Ok(bytes)
}

fn parse_document_ir(document_xml: &[u8]) -> Result<DocumentIr, DocxCodecError> {
    let mut reader = Reader::from_reader(document_xml);
    reader.config_mut().check_end_names = true;
    let mut buffer = Vec::new();
    loop {
        match reader
            .read_event_into(&mut buffer)
            .map_err(|_| DocxCodecError::Invalid("XML"))?
        {
            Event::Decl(_) => {}
            Event::Text(text) if text.as_ref().iter().all(u8::is_ascii_whitespace) => {}
            Event::Start(root) if root.name().as_ref() == b"w:document" => {
                let mut encoded_ir = None;
                for attribute in root.attributes().with_checks(true) {
                    let attribute =
                        attribute.map_err(|_| DocxCodecError::Invalid("XML attribute"))?;
                    if attribute.key.as_ref() == b"ozma:ir" {
                        if encoded_ir.is_some() {
                            return Err(DocxCodecError::Invalid("duplicate IR metadata"));
                        }
                        encoded_ir = Some(
                            attribute
                                .decode_and_unescape_value(reader.decoder())
                                .map_err(|_| DocxCodecError::Invalid("IR metadata"))?
                                .into_owned(),
                        );
                    }
                }
                let encoded_ir = encoded_ir.ok_or(DocxCodecError::Invalid("IR metadata"))?;
                if encoded_ir.len() > MAX_DOCUMENT_BYTES.saturating_mul(2) {
                    return Err(DocxCodecError::TooLarge);
                }
                let ir_bytes = unhex(&encoded_ir)?;
                if ir_bytes.len() > MAX_DOCUMENT_BYTES {
                    return Err(DocxCodecError::TooLarge);
                }
                let document: DocumentIr = serde_json::from_slice(&ir_bytes)
                    .map_err(|_| DocxCodecError::Invalid("IR metadata"))?;
                document.validate()?;
                if document.canonical_bytes()? != ir_bytes {
                    return Err(DocxCodecError::Invalid("noncanonical IR metadata"));
                }
                return Ok(document);
            }
            Event::Eof => return Err(DocxCodecError::Invalid("document root")),
            _ => return Err(DocxCodecError::Invalid("document root")),
        }
        buffer.clear();
    }
}

#[derive(Default)]
struct ImportedParagraph {
    text: String,
    heading_level: Option<u8>,
    in_cell: bool,
}

fn parse_subset_document(document_xml: &[u8]) -> Result<Vec<DocumentBlock>, DocxCodecError> {
    if document_xml.len() > MAX_DOCX_XML_BYTES {
        return Err(DocxCodecError::TooLarge);
    }
    let mut reader = Reader::from_reader(document_xml);
    reader.config_mut().check_end_names = true;
    let mut buffer = Vec::new();
    let mut stack: Vec<Vec<u8>> = Vec::new();
    let mut blocks = Vec::new();
    let mut paragraph: Option<ImportedParagraph> = None;
    let mut table_rows: Option<Vec<Vec<String>>> = None;
    let mut row: Option<Vec<String>> = None;
    let mut cell: Option<(String, bool)> = None;
    let mut saw_root = false;
    let mut saw_body = false;
    let mut closed_root = false;

    loop {
        let event = reader
            .read_event_into(&mut buffer)
            .map_err(|_| DocxCodecError::Invalid("WordprocessingML"))?;
        match event {
            Event::Decl(_) => {
                if saw_root {
                    return Err(DocxCodecError::Invalid("XML declaration position"));
                }
            }
            Event::Start(element) => {
                let name = element.name().as_ref().to_vec();
                let parent = stack.last().map(Vec::as_slice);
                if !stack.is_empty() {
                    reject_word_namespace_rebind(&element)?;
                }
                match name.as_slice() {
                    b"w:document" if !saw_root && stack.is_empty() => {
                        validate_word_namespace(&element, reader.decoder())?;
                        reject_ozma_metadata(&element)?;
                        saw_root = true;
                    }
                    b"w:body" if parent == Some(b"w:document") && !saw_body => {
                        require_no_attributes(&element, "body attributes")?;
                        saw_body = true;
                    }
                    b"w:p" if parent == Some(b"w:body") || parent == Some(b"w:tc") => {
                        require_no_attributes(&element, "paragraph attributes")?;
                        if paragraph.is_some() {
                            return Err(DocxCodecError::Invalid("nested paragraph"));
                        }
                        paragraph = Some(ImportedParagraph {
                            text: String::new(),
                            heading_level: None,
                            in_cell: parent == Some(b"w:tc"),
                        });
                    }
                    b"w:pPr" if parent == Some(b"w:p") => {
                        require_no_attributes(&element, "paragraph properties attributes")?;
                    }
                    b"w:pStyle" if parent == Some(b"w:pPr") => {
                        let level = heading_level(&element, reader.decoder())?;
                        paragraph
                            .as_mut()
                            .ok_or(DocxCodecError::Invalid("paragraph style scope"))?
                            .heading_level = level;
                    }
                    b"w:r" if parent == Some(b"w:p") => {
                        require_no_attributes(&element, "run attributes")?;
                    }
                    b"w:t" if parent == Some(b"w:r") && paragraph.is_some() => {
                        validate_text_attributes(&element, reader.decoder())?;
                    }
                    b"w:tab" | b"w:br" if parent == Some(b"w:r") && paragraph.is_some() => {
                        if !element.attributes().with_checks(true).next().is_none() {
                            return Err(DocxCodecError::Invalid("break attributes"));
                        }
                        append_break(name.as_slice(), paragraph.as_mut().unwrap())?;
                    }
                    b"w:tbl" if parent == Some(b"w:body") && table_rows.is_none() => {
                        require_no_attributes(&element, "table attributes")?;
                        table_rows = Some(Vec::new());
                    }
                    b"w:tr" if parent == Some(b"w:tbl") && row.is_none() => {
                        require_no_attributes(&element, "table row attributes")?;
                        row = Some(Vec::new());
                    }
                    b"w:tc" if parent == Some(b"w:tr") && cell.is_none() => {
                        require_no_attributes(&element, "table cell attributes")?;
                        cell = Some((String::new(), false));
                    }
                    b"w:rPr" if parent == Some(b"w:r") => {
                        return Err(DocxCodecError::Invalid("run formatting"));
                    }
                    b"w:tblPr" | b"w:tblGrid" | b"w:tcPr" | b"w:sectPr" => {
                        return Err(DocxCodecError::Invalid("unsupported formatting"));
                    }
                    b"w:document" | b"w:body" | b"w:p" | b"w:pPr" | b"w:pStyle" | b"w:r"
                    | b"w:t" | b"w:tab" | b"w:br" | b"w:tbl" | b"w:tr" | b"w:tc" | b"w:rPr" => {
                        return Err(DocxCodecError::Invalid("WordprocessingML structure"));
                    }
                    _ => return Err(DocxCodecError::Invalid("unsupported WordprocessingML")),
                }
                stack.push(name);
            }
            Event::Empty(element) => {
                let name = element.name().as_ref().to_vec();
                let parent = stack.last().map(Vec::as_slice);
                reject_word_namespace_rebind(&element)?;
                match name.as_slice() {
                    b"w:pStyle" if parent == Some(b"w:pPr") => {
                        let level = heading_level(&element, reader.decoder())?;
                        paragraph
                            .as_mut()
                            .ok_or(DocxCodecError::Invalid("paragraph style scope"))?
                            .heading_level = level;
                    }
                    b"w:tab" | b"w:br" if parent == Some(b"w:r") && paragraph.is_some() => {
                        require_no_attributes(&element, "break attributes")?;
                        append_break(name.as_slice(), paragraph.as_mut().unwrap())?;
                    }
                    b"w:p" if parent == Some(b"w:body") => {
                        require_no_attributes(&element, "paragraph attributes")?;
                        blocks.push(DocumentBlock::Paragraph {
                            id: stable_block_id(blocks.len()),
                            text: String::new(),
                        });
                    }
                    b"w:p" if parent == Some(b"w:tc") => {
                        require_no_attributes(&element, "paragraph attributes")?;
                        let cell = cell
                            .as_mut()
                            .ok_or(DocxCodecError::Invalid("table cell state"))?;
                        if cell.1 {
                            cell.0.push('\n');
                        }
                        cell.1 = true;
                    }
                    b"w:pPr" if parent == Some(b"w:p") => {}
                    b"w:rPr" if parent == Some(b"w:r") => {}
                    b"w:tblPr" if parent == Some(b"w:tbl") => {}
                    b"w:tblGrid" if parent == Some(b"w:tbl") => {}
                    b"w:tcPr" if parent == Some(b"w:tc") => {}
                    b"w:sectPr" if parent == Some(b"w:body") => {}
                    b"w:r" if parent == Some(b"w:p") => {
                        require_no_attributes(&element, "run attributes")?;
                    }
                    b"w:t" if parent == Some(b"w:r") => {
                        validate_text_attributes(&element, reader.decoder())?;
                    }
                    _ => return Err(DocxCodecError::Invalid("unsupported empty element")),
                }
                if matches!(
                    name.as_slice(),
                    b"w:p"
                        | b"w:pPr"
                        | b"w:rPr"
                        | b"w:tblPr"
                        | b"w:tblGrid"
                        | b"w:tcPr"
                        | b"w:sectPr"
                        | b"w:r"
                        | b"w:t"
                ) {
                    require_no_attributes(&element, "empty element attributes")?;
                }
            }
            Event::Text(text) => {
                if stack.last().is_some_and(|name| name.as_slice() == b"w:t") {
                    let decoded = text
                        .decode()
                        .map_err(|_| DocxCodecError::Invalid("text encoding"))?;
                    let unescaped = quick_xml::escape::unescape(&decoded)
                        .map_err(|_| DocxCodecError::Invalid("text escape"))?;
                    paragraph
                        .as_mut()
                        .ok_or(DocxCodecError::Invalid("text scope"))?
                        .text
                        .push_str(&unescaped);
                } else if !text.as_ref().iter().all(u8::is_ascii_whitespace) {
                    return Err(DocxCodecError::Invalid("unexpected XML text"));
                }
            }
            Event::GeneralRef(reference)
                if stack.last().is_some_and(|name| name.as_slice() == b"w:t") =>
            {
                let value = reference
                    .resolve_char_ref()
                    .map_err(|_| DocxCodecError::Invalid("character reference"))?
                    .or_else(|| match reference.decode().ok()?.as_ref() {
                        "amp" => Some('&'),
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "quot" => Some('"'),
                        "apos" => Some('\''),
                        _ => None,
                    })
                    .ok_or(DocxCodecError::Invalid("named entity"))?;
                paragraph
                    .as_mut()
                    .ok_or(DocxCodecError::Invalid("reference scope"))?
                    .text
                    .push(value);
            }
            Event::End(element) => {
                let name = element.name();
                if stack.last().map(Vec::as_slice) != Some(name.as_ref()) {
                    return Err(DocxCodecError::Invalid("element nesting"));
                }
                match name.as_ref() {
                    b"w:p" => {
                        let paragraph = paragraph
                            .take()
                            .ok_or(DocxCodecError::Invalid("paragraph state"))?;
                        if paragraph.in_cell {
                            let cell = cell
                                .as_mut()
                                .ok_or(DocxCodecError::Invalid("table cell state"))?;
                            if cell.1 {
                                cell.0.push('\n');
                            }
                            cell.0.push_str(&paragraph.text);
                            cell.1 = true;
                        } else {
                            let id = stable_block_id(blocks.len());
                            blocks.push(match paragraph.heading_level {
                                Some(level) => DocumentBlock::Heading {
                                    id,
                                    level,
                                    text: paragraph.text,
                                },
                                None => DocumentBlock::Paragraph {
                                    id,
                                    text: paragraph.text,
                                },
                            });
                        }
                    }
                    b"w:tc" => {
                        let (value, has_paragraph) =
                            cell.take().ok_or(DocxCodecError::Invalid("cell state"))?;
                        if !has_paragraph {
                            return Err(DocxCodecError::Invalid("empty table cell"));
                        }
                        row.as_mut()
                            .ok_or(DocxCodecError::Invalid("row state"))?
                            .push(value);
                    }
                    b"w:tr" => {
                        let row = row.take().ok_or(DocxCodecError::Invalid("row state"))?;
                        if row.is_empty() {
                            return Err(DocxCodecError::Invalid("empty table row"));
                        }
                        table_rows
                            .as_mut()
                            .ok_or(DocxCodecError::Invalid("table state"))?
                            .push(row);
                    }
                    b"w:tbl" => {
                        let rows = table_rows
                            .take()
                            .ok_or(DocxCodecError::Invalid("table state"))?;
                        let id = stable_block_id(blocks.len());
                        blocks.push(DocumentBlock::Table { id, rows });
                    }
                    b"w:document" => closed_root = true,
                    _ => {}
                }
                stack.pop();
            }
            Event::Eof => break,
            _ => return Err(DocxCodecError::Invalid("unsupported XML event")),
        }
        buffer.clear();
    }
    if !saw_root
        || !saw_body
        || !closed_root
        || !stack.is_empty()
        || paragraph.is_some()
        || table_rows.is_some()
        || row.is_some()
        || cell.is_some()
        || blocks.len() > MAX_BLOCKS
    {
        return Err(DocxCodecError::Invalid("incomplete document"));
    }
    Ok(blocks)
}

fn heading_level(
    element: &quick_xml::events::BytesStart<'_>,
    decoder: quick_xml::encoding::Decoder,
) -> Result<Option<u8>, DocxCodecError> {
    let mut value = None;
    for attribute in element.attributes().with_checks(true) {
        let attribute = attribute.map_err(|_| DocxCodecError::Invalid("style attribute"))?;
        if attribute.key.as_ref() != b"w:val" || value.is_some() {
            return Err(DocxCodecError::Invalid("style attribute"));
        }
        value = Some(
            attribute
                .decode_and_unescape_value(decoder)
                .map_err(|_| DocxCodecError::Invalid("style value"))?
                .into_owned(),
        );
    }
    match value.as_deref() {
        Some("Normal") => Ok(None),
        Some("Heading1") => Ok(Some(1)),
        Some("Heading2") => Ok(Some(2)),
        Some("Heading3") => Ok(Some(3)),
        Some("Heading4") => Ok(Some(4)),
        Some("Heading5") => Ok(Some(5)),
        Some("Heading6") => Ok(Some(6)),
        None => Ok(None),
        _ => Err(DocxCodecError::Invalid("paragraph style")),
    }
}

fn require_no_attributes(
    element: &quick_xml::events::BytesStart<'_>,
    error: &'static str,
) -> Result<(), DocxCodecError> {
    if element.attributes().with_checks(true).next().is_some() {
        return Err(DocxCodecError::Invalid(error));
    }
    Ok(())
}

fn validate_text_attributes(
    element: &quick_xml::events::BytesStart<'_>,
    decoder: quick_xml::encoding::Decoder,
) -> Result<(), DocxCodecError> {
    let mut preserve_space = false;
    for attribute in element.attributes().with_checks(true) {
        let attribute = attribute.map_err(|_| DocxCodecError::Invalid("text attribute"))?;
        if attribute.key.as_ref() != b"xml:space" || preserve_space {
            return Err(DocxCodecError::Invalid("text attribute"));
        }
        let value = attribute
            .decode_and_unescape_value(decoder)
            .map_err(|_| DocxCodecError::Invalid("text attribute"))?;
        if value != "preserve" {
            return Err(DocxCodecError::Invalid("text whitespace mode"));
        }
        preserve_space = true;
    }
    Ok(())
}

fn validate_word_namespace(
    element: &quick_xml::events::BytesStart<'_>,
    decoder: quick_xml::encoding::Decoder,
) -> Result<(), DocxCodecError> {
    let mut namespace = None;
    for attribute in element.attributes().with_checks(true) {
        let attribute = attribute.map_err(|_| DocxCodecError::Invalid("namespace attribute"))?;
        if attribute.key.as_ref() == b"xmlns:w" {
            if namespace.is_some() {
                return Err(DocxCodecError::Invalid("WordprocessingML namespace"));
            }
            namespace = Some(
                attribute
                    .decode_and_unescape_value(decoder)
                    .map_err(|_| DocxCodecError::Invalid("WordprocessingML namespace"))?
                    .into_owned(),
            );
        } else {
            return Err(DocxCodecError::Invalid("unsupported document attribute"));
        }
    }
    if namespace.as_deref() != Some("http://schemas.openxmlformats.org/wordprocessingml/2006/main")
    {
        return Err(DocxCodecError::Invalid("WordprocessingML namespace"));
    }
    Ok(())
}

fn reject_ozma_metadata(element: &quick_xml::events::BytesStart<'_>) -> Result<(), DocxCodecError> {
    for attribute in element.attributes().with_checks(true) {
        let attribute = attribute.map_err(|_| DocxCodecError::Invalid("metadata attribute"))?;
        if attribute.key.as_ref().starts_with(b"ozma:") {
            return Err(DocxCodecError::Invalid(
                "Ozma-marked package requires the provenance-preserving decoder",
            ));
        }
    }
    Ok(())
}

fn reject_word_namespace_rebind(
    element: &quick_xml::events::BytesStart<'_>,
) -> Result<(), DocxCodecError> {
    for attribute in element.attributes().with_checks(true) {
        let attribute = attribute.map_err(|_| DocxCodecError::Invalid("namespace attribute"))?;
        if attribute.key.as_ref() == b"xmlns:w" {
            return Err(DocxCodecError::Invalid("nested WordprocessingML namespace"));
        }
    }
    Ok(())
}

fn append_break(name: &[u8], paragraph: &mut ImportedParagraph) -> Result<(), DocxCodecError> {
    paragraph.text.push(match name {
        b"w:tab" => '\t',
        b"w:br" => '\n',
        _ => return Err(DocxCodecError::Invalid("break type")),
    });
    Ok(())
}

fn stable_block_id(index: usize) -> String {
    format!("docx-block-{index:08}")
}

fn render_document(document: &DocumentIr, encoded_ir: &str) -> String {
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\" xmlns:mc=\"http://schemas.openxmlformats.org/markup-compatibility/2006\" xmlns:ozma=\"urn:ozmaos:document-ir:v1\" mc:Ignorable=\"ozma\" ozma:ir=\"{encoded_ir}\"><w:body>"
    );
    for block in &document.blocks {
        match block {
            DocumentBlock::Heading { id, level, text } => {
                xml.push_str(&format!(
                    "<w:p ozma:id=\"{}\"><w:pPr><w:pStyle w:val=\"Heading{level}\"/></w:pPr>",
                    escape_attr(id)
                ));
                render_runs(text, &mut xml);
                xml.push_str("</w:p>");
            }
            DocumentBlock::Paragraph { id, text } => {
                xml.push_str(&format!("<w:p ozma:id=\"{}\">", escape_attr(id)));
                render_runs(text, &mut xml);
                xml.push_str("</w:p>");
            }
            DocumentBlock::Table { id, rows } => {
                xml.push_str(&format!("<w:tbl ozma:id=\"{}\">", escape_attr(id)));
                for row in rows {
                    xml.push_str("<w:tr>");
                    for cell in row {
                        xml.push_str("<w:tc><w:p>");
                        render_runs(cell, &mut xml);
                        xml.push_str("</w:p></w:tc>");
                    }
                    xml.push_str("</w:tr>");
                }
                xml.push_str("</w:tbl>");
            }
        }
    }
    xml.push_str("<w:sectPr/></w:body></w:document>");
    xml
}

fn render_runs(text: &str, xml: &mut String) {
    if text.is_empty() {
        return;
    }
    let mut piece = String::new();
    for character in text.chars() {
        match character {
            '\n' => {
                render_text_piece(&piece, xml);
                piece.clear();
                xml.push_str("<w:r><w:br/></w:r>");
            }
            '\t' => {
                render_text_piece(&piece, xml);
                piece.clear();
                xml.push_str("<w:r><w:tab/></w:r>");
            }
            _ => piece.push(character),
        }
    }
    render_text_piece(&piece, xml);
}

fn render_text_piece(text: &str, xml: &mut String) {
    if text.is_empty() {
        return;
    }
    xml.push_str("<w:r><w:t xml:space=\"preserve\">");
    xml.push_str(&escape_text(text));
    xml.push_str("</w:t></w:r>");
}

fn escape_text(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn escape_attr(value: &str) -> String {
    escape_text(value)
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn unhex(value: &str) -> Result<Vec<u8>, DocxCodecError> {
    if !value.len().is_multiple_of(2)
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(DocxCodecError::Invalid("IR metadata encoding"));
    }
    let mut output = Vec::with_capacity(value.len() / 2);
    let (pairs, _) = value.as_bytes().as_chunks::<2>();
    for pair in pairs {
        let high = hex_nibble(pair[0]).ok_or(DocxCodecError::Invalid("IR metadata encoding"))?;
        let low = hex_nibble(pair[1]).ok_or(DocxCodecError::Invalid("IR metadata encoding"))?;
        output.push((high << 4) | low);
    }
    Ok(output)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(parts: Vec<(String, Vec<u8>)>) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            for (name, content) in parts {
                writer
                    .start_file(name, SimpleFileOptions::default())
                    .unwrap();
                writer.write_all(&content).unwrap();
            }
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    fn parts(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut archive = ZipArchive::new(Cursor::new(bytes)).unwrap();
        (0..archive.len())
            .map(|index| {
                let mut file = archive.by_index(index).unwrap();
                let name = file.name().to_owned();
                let mut content = Vec::new();
                file.read_to_end(&mut content).unwrap();
                (name, content)
            })
            .collect()
    }

    fn sample() -> DocumentIr {
        DocumentIr {
            schema_version: 1,
            source: crate::document_ir::DocumentSource {
                provider: "ozmafs".into(),
                item_id: "docx-sample".into(),
                revision: 7,
                source_sha256: "a".repeat(64),
            },
            blocks: vec![
                DocumentBlock::Heading {
                    id: "h1".into(),
                    level: 2,
                    text: "Hello <Ozma>".into(),
                },
                DocumentBlock::Paragraph {
                    id: "p1".into(),
                    text: "space  & quote \"\nline".into(),
                },
                DocumentBlock::Table {
                    id: "t1".into(),
                    rows: vec![vec!["a".into(), "b".into()], vec!["c".into(), "d".into()]],
                },
            ],
        }
    }

    #[test]
    fn docx_roundtrip_preserves_source_block_ids_and_text() {
        let document = sample();
        let bytes = encode(&document).unwrap();
        assert_eq!(encode(&document).unwrap(), bytes);
        assert_eq!(decode(&bytes).unwrap(), document);
        let package_source = DocumentSource {
            provider: "ozmafs".into(),
            item_id: "docx-export".into(),
            revision: 1,
            source_sha256: format!("{:x}", Sha256::digest(&bytes)),
        };
        assert!(import_subset(&bytes, package_source).is_err());
        assert!(bytes.starts_with(b"PK"));
    }

    #[test]
    fn imports_restricted_external_wordprocessingml_with_bound_source() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>
<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Title &amp; heading</w:t></w:r></w:p>
<w:p><w:r><w:t xml:space="preserve"> leading </w:t><w:br/><w:t>next</w:t></w:r></w:p>
<w:tbl><w:tr><w:tc><w:p><w:r><w:t>A</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>B</w:t></w:r></w:p></w:tc></w:tr></w:tbl>
<w:sectPr/></w:body></w:document>"#;
        let bytes = package(vec![
            (CONTENT_TYPES.into(), CONTENT_TYPES_XML.as_bytes().to_vec()),
            (ROOT_RELS.into(), ROOT_RELS_XML.as_bytes().to_vec()),
            (DOCUMENT_XML.into(), xml.to_vec()),
        ]);
        let digest = format!("{:x}", Sha256::digest(&bytes));
        let source = DocumentSource {
            provider: "ozmafs".into(),
            item_id: "imported".into(),
            revision: 9,
            source_sha256: digest,
        };
        let imported = import_subset(&bytes, source.clone()).unwrap();
        assert_eq!(imported.source, source);
        assert_eq!(
            imported.blocks,
            vec![
                DocumentBlock::Heading {
                    id: "docx-block-00000000".into(),
                    level: 1,
                    text: "Title & heading".into(),
                },
                DocumentBlock::Paragraph {
                    id: "docx-block-00000001".into(),
                    text: " leading \nnext".into(),
                },
                DocumentBlock::Table {
                    id: "docx-block-00000002".into(),
                    rows: vec![vec!["A".into(), "B".into()]],
                },
            ]
        );
    }

    #[test]
    fn external_import_rejects_formatting_relationships_and_wrong_source_digest() {
        let make_doc = |xml: &[u8], extra: Option<(&str, &[u8])>| {
            let mut package_parts = vec![
                (CONTENT_TYPES.into(), CONTENT_TYPES_XML.as_bytes().to_vec()),
                (ROOT_RELS.into(), ROOT_RELS_XML.as_bytes().to_vec()),
                (DOCUMENT_XML.into(), xml.to_vec()),
            ];
            if let Some((name, content)) = extra {
                package_parts.push((name.into(), content.to_vec()));
            }
            package(package_parts)
        };
        let source_for = |bytes: &[u8]| DocumentSource {
            provider: "ozmafs".into(),
            item_id: "external".into(),
            revision: 2,
            source_sha256: format!("{:x}", Sha256::digest(bytes)),
        };
        let simple = br#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>x</w:t></w:r></w:p></w:body></w:document>"#;
        let formatted = br#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:rPr><w:b/></w:rPr><w:t>x</w:t></w:r></w:p></w:body></w:document>"#;
        let bytes = make_doc(formatted, None);
        assert!(import_subset(&bytes, source_for(&bytes)).is_err());

        // Revision, language, and layout attributes are outside this import
        // subset; accepting them would silently discard source semantics.
        for xml in [
            br#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p w:rsidR="001"><w:r><w:t>x</w:t></w:r></w:p></w:body></w:document>"#.as_slice(),
            br#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t xml:lang="en">x</w:t></w:r></w:p></w:body></w:document>"#.as_slice(),
            br#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:body><w:p><w:r><w:t>x</w:t></w:r></w:p></w:body></w:document>"#.as_slice(),
        ] {
            let bytes = make_doc(xml, None);
            assert!(import_subset(&bytes, source_for(&bytes)).is_err());
        }

        let trailing_root = br#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p/></w:body></w:document><w:document/>"#;
        let bytes = make_doc(trailing_root, None);
        assert!(import_subset(&bytes, source_for(&bytes)).is_err());

        let bytes = make_doc(simple, Some(("word/comments.xml", b"<comments/>")));
        assert!(import_subset(&bytes, source_for(&bytes)).is_err());

        let bytes = make_doc(simple, None);
        let mut wrong_source = source_for(&bytes);
        wrong_source.source_sha256 = "0".repeat(64);
        assert!(import_subset(&bytes, wrong_source).is_err());
    }

    #[test]
    fn rejects_package_additions_and_document_edits() {
        let encoded = encode(&sample()).unwrap();
        let original_parts = parts(&encoded);

        let mut edited_parts = original_parts.clone();
        for (name, bytes) in &mut edited_parts {
            if name == DOCUMENT_XML {
                *bytes = String::from_utf8(bytes.clone())
                    .unwrap()
                    .replace("Hello &lt;Ozma&gt;", "Edited text")
                    .into_bytes();
            }
        }
        assert!(decode(&package(edited_parts)).is_err());

        let mut extended_parts = original_parts;
        extended_parts.push(("word/comments.xml".into(), b"<comments/>".to_vec()));
        assert!(decode(&package(extended_parts)).is_err());
    }

    #[test]
    fn rejects_oversized_packages_and_invalid_ir_metadata() {
        assert!(matches!(
            decode(&vec![0; MAX_DOCX_BYTES + 1]),
            Err(DocxCodecError::TooLarge)
        ));
        let mut invalid_parts = parts(&encode(&sample()).unwrap());
        for (name, content) in &mut invalid_parts {
            if name == DOCUMENT_XML {
                *content = String::from_utf8(content.clone())
                    .unwrap()
                    .replace("ozma:ir=\"", "ozma:ir=\"!")
                    .into_bytes();
            }
        }
        assert!(decode(&package(invalid_parts)).is_err());
    }
}
