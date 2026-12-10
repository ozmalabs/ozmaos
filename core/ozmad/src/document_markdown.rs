//! Bounded deterministic Markdown interchange for the document IR v1 subset.
//!
//! The codec emits readable Markdown plus private HTML comments carrying the
//! exact source provenance and block records. Decoding accepts only this
//! canonical dialect and verifies that the visible Markdown matches those
//! records. It is not a general CommonMark importer and does not preserve
//! provider-native comments, tracked changes, or formatting absent from IR v1.

use crate::document_ir::{
    DocumentBlock, DocumentIr, DocumentIrError, DocumentSource, MAX_BLOCKS, MAX_DOCUMENT_BYTES,
};
use serde::{Deserialize, Serialize};

const SOURCE_PREFIX: &str = "<!-- ozmaos-document-ir:v1:source:";
const BLOCK_PREFIX: &str = "<!-- ozmaos-document-ir:v1:block:";
const COMMENT_SUFFIX: &str = " -->";
/// Metadata hex encoding and visible Markdown can expand the bounded IR.
pub const MAX_MARKDOWN_BYTES: usize = MAX_DOCUMENT_BYTES * 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkdownCodecError {
    Invalid(&'static str),
    TooLarge,
    Ir(DocumentIrError),
}

impl std::fmt::Display for MarkdownCodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(field) => write!(f, "invalid document Markdown {field}"),
            Self::TooLarge => f.write_str("document Markdown exceeds its byte limit"),
            Self::Ir(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for MarkdownCodecError {}

impl From<DocumentIrError> for MarkdownCodecError {
    fn from(value: DocumentIrError) -> Self {
        Self::Ir(value)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceEnvelope {
    schema_version: u16,
    source: DocumentSource,
}

/// Render a validated IR document as deterministic Markdown.
pub fn encode(document: &DocumentIr) -> Result<Vec<u8>, MarkdownCodecError> {
    document.validate()?;
    if document.blocks.len() > MAX_BLOCKS {
        return Err(MarkdownCodecError::Invalid("block count"));
    }
    let source = SourceEnvelope {
        schema_version: document.schema_version,
        source: document.source.clone(),
    };
    let mut output = String::new();
    output.push_str(SOURCE_PREFIX);
    output
        .push_str(&hex(&serde_json::to_vec(&source)
            .map_err(|_| MarkdownCodecError::Invalid("source encoding"))?));
    output.push_str(COMMENT_SUFFIX);
    output.push('\n');
    for block in &document.blocks {
        output.push_str(BLOCK_PREFIX);
        output.push_str(&hex(&serde_json::to_vec(block)
            .map_err(|_| MarkdownCodecError::Invalid("block encoding"))?));
        output.push_str(COMMENT_SUFFIX);
        output.push('\n');
        output.push_str(&render_block(block));
        output.push_str("\n\n");
    }
    if output.len() > MAX_MARKDOWN_BYTES {
        return Err(MarkdownCodecError::TooLarge);
    }
    Ok(output.into_bytes())
}

/// Decode only the canonical Markdown dialect produced by [`encode`].
///
/// Requiring exact re-encoding prevents edited display text from disagreeing
/// with the machine-readable block records. Callers importing arbitrary
/// Markdown need a separate parser and an explicit lossy-conversion report.
pub fn decode(input: &[u8]) -> Result<DocumentIr, MarkdownCodecError> {
    if input.len() > MAX_MARKDOWN_BYTES {
        return Err(MarkdownCodecError::TooLarge);
    }
    let text = std::str::from_utf8(input).map_err(|_| MarkdownCodecError::Invalid("UTF-8"))?;
    let mut lines = text.split_terminator('\n');
    let source_line = lines
        .next()
        .ok_or(MarkdownCodecError::Invalid("source envelope"))?;
    let source_bytes = parse_comment(source_line, SOURCE_PREFIX)?;
    let source: SourceEnvelope = serde_json::from_slice(&source_bytes)
        .map_err(|_| MarkdownCodecError::Invalid("source envelope"))?;
    let lines: Vec<&str> = lines.collect();
    let mut blocks = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        let line = lines[index];
        if line.is_empty() {
            index += 1;
            continue;
        }
        let block_bytes = parse_comment(line, BLOCK_PREFIX)?;
        let block: DocumentBlock = serde_json::from_slice(&block_bytes)
            .map_err(|_| MarkdownCodecError::Invalid("block envelope"))?;
        if blocks.len() >= MAX_BLOCKS {
            return Err(MarkdownCodecError::Invalid("block count"));
        }
        blocks.push(block);
        index += 1;
        let mut has_display = false;
        while index < lines.len() && !lines[index].is_empty() {
            let display_line = lines[index];
            if display_line.starts_with(BLOCK_PREFIX) {
                return Err(MarkdownCodecError::Invalid("block separator"));
            }
            has_display = true;
            index += 1;
        }
        if !has_display {
            return Err(MarkdownCodecError::Invalid("block display"));
        }
        // Consume the one blank separator emitted after each block. Exact
        // re-encoding below rejects missing, duplicated, or trailing extras.
        if index < lines.len() && lines[index].is_empty() {
            index += 1;
        }
    }
    let document = DocumentIr {
        schema_version: source.schema_version,
        source: source.source,
        blocks,
    };
    document.validate()?;
    if encode(&document)?.as_slice() != input {
        return Err(MarkdownCodecError::Invalid("noncanonical Markdown"));
    }
    Ok(document)
}

fn parse_comment(line: &str, prefix: &str) -> Result<Vec<u8>, MarkdownCodecError> {
    let value = line
        .strip_prefix(prefix)
        .and_then(|value| value.strip_suffix(COMMENT_SUFFIX))
        .filter(|value| !value.is_empty())
        .ok_or(MarkdownCodecError::Invalid("metadata comment"))?;
    unhex(value)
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

fn unhex(value: &str) -> Result<Vec<u8>, MarkdownCodecError> {
    if !value.len().is_multiple_of(2)
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(MarkdownCodecError::Invalid("metadata encoding"));
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    let mut bytes = value.bytes();
    while let Some(high_byte) = bytes.next() {
        let low_byte = bytes
            .next()
            .ok_or(MarkdownCodecError::Invalid("metadata encoding"))?;
        let high = hex_nibble(high_byte).ok_or(MarkdownCodecError::Invalid("metadata encoding"))?;
        let low = hex_nibble(low_byte).ok_or(MarkdownCodecError::Invalid("metadata encoding"))?;
        out.push((high << 4) | low);
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn render_block(block: &DocumentBlock) -> String {
    match block {
        DocumentBlock::Heading { level, text, .. } => {
            format!(
                "{} {}",
                "#".repeat(*level as usize),
                markdown_text(text, false)
            )
        }
        DocumentBlock::Paragraph { text, .. } if text.is_empty() => {
            "<!-- ozmaos-empty-block -->".into()
        }
        DocumentBlock::Paragraph { text, .. } => markdown_text(text, false),
        DocumentBlock::Table { rows, .. } => {
            let columns = rows[0].len();
            let mut lines = Vec::with_capacity(rows.len() + 1);
            lines.push(markdown_row(&rows[0]));
            lines.push(format!("|{}|", vec![" --- "; columns].join("|")));
            for row in rows.iter().skip(1) {
                lines.push(markdown_row(row));
            }
            lines.join("\n")
        }
    }
}

fn markdown_row(row: &[String]) -> String {
    format!(
        "| {} |",
        row.iter()
            .map(|cell| markdown_text(cell, true))
            .collect::<Vec<_>>()
            .join(" | ")
    )
}

fn markdown_text(text: &str, table: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\n' => out.push_str("<br />"),
            '\t' => out.push_str("&#9;"),
            '|' if table => out.push_str("\\|"),
            '\\' | '`' | '*' | '_' | '{' | '}' | '[' | ']' | '(' | ')' | '#' | '+' | '-' | '.'
            | '!' | '~' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> DocumentIr {
        DocumentIr {
            schema_version: 1,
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
                    text: "Release #1".into(),
                },
                DocumentBlock::Paragraph {
                    id: "paragraph-1".into(),
                    text: "Stable <text>\nwith *markup* & tabs\t.".into(),
                },
                DocumentBlock::Paragraph {
                    id: "paragraph-empty".into(),
                    text: String::new(),
                },
                DocumentBlock::Table {
                    id: "table-1".into(),
                    rows: vec![
                        vec!["Name".into(), "Value|kind".into()],
                        vec!["mode".into(), "safe".into()],
                    ],
                },
            ],
        }
    }

    #[test]
    fn markdown_roundtrip_is_canonical_and_preserves_source_and_block_ids() {
        let input = sample();
        let first = encode(&input).unwrap();
        let second = encode(&input).unwrap();
        assert_eq!(first, second);
        let decoded = decode(&first).unwrap();
        assert_eq!(decoded, input);
        assert_eq!(decoded.source.revision, 7);
        assert_eq!(decoded.source.source_sha256, "a".repeat(64));
        assert!(String::from_utf8(first)
            .unwrap()
            .contains("| Value\\|kind |"));
    }

    #[test]
    fn edited_visible_markdown_is_rejected_against_metadata() {
        let mut encoded = encode(&sample()).unwrap();
        let position = encoded
            .windows(b"Release".len())
            .position(|window| window == b"Release")
            .unwrap();
        encoded[position] = b'X';
        assert!(matches!(
            decode(&encoded),
            Err(MarkdownCodecError::Invalid(_))
        ));
    }

    #[test]
    fn malformed_metadata_unknown_fields_and_oversize_input_fail_closed() {
        assert!(matches!(
            decode(b"<!-- ozmaos-document-ir:v1:source:GG -->\n"),
            Err(MarkdownCodecError::Invalid(_))
        ));
        let mut extra = encode(&sample()).unwrap();
        let source = serde_json::to_vec(&serde_json::json!({
            "schema_version":1,
            "source":{"provider":"ozmafs","item_id":"doc-1","revision":7,"source_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","extra":true}
        })).unwrap();
        let first_end = extra.iter().position(|byte| *byte == b'\n').unwrap();
        extra.splice(
            SOURCE_PREFIX.len()..first_end - COMMENT_SUFFIX.len(),
            hex(&source).bytes(),
        );
        assert!(matches!(
            decode(&extra),
            Err(MarkdownCodecError::Invalid(_))
        ));
        assert_eq!(
            decode(&vec![b'x'; MAX_MARKDOWN_BYTES + 1]),
            Err(MarkdownCodecError::TooLarge)
        );
    }
}
