//! Bounded deterministic HTML interchange for the document IR v1 subset.
//!
//! The codec emits one canonical HTML line per block plus private HTML
//! comments carrying source provenance and block records. It does not parse
//! general HTML: decoding accepts only byte-for-byte output from [`encode`].

use crate::document_ir::{
    DocumentBlock, DocumentIr, DocumentIrError, DocumentSource, MAX_BLOCKS, MAX_DOCUMENT_BYTES,
};
use serde::{Deserialize, Serialize};

const SOURCE_PREFIX: &str = "<!-- ozmaos-document-ir:v1:source:";
const BLOCK_PREFIX: &str = "<!-- ozmaos-document-ir:v1:block:";
const COMMENT_SUFFIX: &str = " -->";

/// Metadata is hex encoded and visible HTML can expand the bounded IR.
pub const MAX_HTML_BYTES: usize = MAX_DOCUMENT_BYTES * 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HtmlCodecError {
    Invalid(&'static str),
    TooLarge,
    Ir(DocumentIrError),
}

impl std::fmt::Display for HtmlCodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(field) => write!(f, "invalid document HTML {field}"),
            Self::TooLarge => f.write_str("document HTML exceeds its byte limit"),
            Self::Ir(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for HtmlCodecError {}

impl From<DocumentIrError> for HtmlCodecError {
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

/// Render a validated IR document as deterministic, restricted HTML.
pub fn encode(document: &DocumentIr) -> Result<Vec<u8>, HtmlCodecError> {
    document.validate()?;
    if document.blocks.len() > MAX_BLOCKS {
        return Err(HtmlCodecError::Invalid("block count"));
    }
    let source = SourceEnvelope {
        schema_version: document.schema_version,
        source: document.source.clone(),
    };
    let mut output = String::new();
    output.push_str(SOURCE_PREFIX);
    output.push_str(&hex(
        &serde_json::to_vec(&source).map_err(|_| HtmlCodecError::Invalid("source encoding"))?
    ));
    output.push_str(COMMENT_SUFFIX);
    output.push('\n');
    for block in &document.blocks {
        output.push_str(BLOCK_PREFIX);
        output
            .push_str(&hex(&serde_json::to_vec(block)
                .map_err(|_| HtmlCodecError::Invalid("block encoding"))?));
        output.push_str(COMMENT_SUFFIX);
        output.push('\n');
        output.push_str(&render_block(block));
        output.push('\n');
    }
    if output.len() > MAX_HTML_BYTES {
        return Err(HtmlCodecError::TooLarge);
    }
    Ok(output.into_bytes())
}

/// Decode only the canonical HTML dialect produced by [`encode`].
///
/// Each metadata block must be followed by exactly one display line, and the
/// complete input must equal a fresh encoding of the decoded IR. This rejects
/// edits, attributes, scripts, alternate entities, malformed nesting and
/// arbitrary HTML semantics rather than silently importing them.
pub fn decode(input: &[u8]) -> Result<DocumentIr, HtmlCodecError> {
    if input.len() > MAX_HTML_BYTES {
        return Err(HtmlCodecError::TooLarge);
    }
    let text = std::str::from_utf8(input).map_err(|_| HtmlCodecError::Invalid("UTF-8"))?;
    let mut lines = text.split_terminator('\n');
    let source_line = lines
        .next()
        .ok_or(HtmlCodecError::Invalid("source envelope"))?;
    let source_bytes = parse_comment(source_line, SOURCE_PREFIX)?;
    let source: SourceEnvelope = serde_json::from_slice(&source_bytes)
        .map_err(|_| HtmlCodecError::Invalid("source envelope"))?;
    let mut blocks = Vec::new();
    while let Some(metadata_line) = lines.next() {
        let block_bytes = parse_comment(metadata_line, BLOCK_PREFIX)?;
        let block: DocumentBlock = serde_json::from_slice(&block_bytes)
            .map_err(|_| HtmlCodecError::Invalid("block envelope"))?;
        if blocks.len() >= MAX_BLOCKS {
            return Err(HtmlCodecError::Invalid("block count"));
        }
        let display_line = lines
            .next()
            .ok_or(HtmlCodecError::Invalid("block display"))?;
        if display_line.is_empty() || display_line.starts_with(BLOCK_PREFIX) {
            return Err(HtmlCodecError::Invalid("block display"));
        }
        blocks.push(block);
    }
    let document = DocumentIr {
        schema_version: source.schema_version,
        source: source.source,
        blocks,
    };
    document.validate()?;
    if encode(&document)?.as_slice() != input {
        return Err(HtmlCodecError::Invalid("noncanonical HTML"));
    }
    Ok(document)
}

fn parse_comment(line: &str, prefix: &str) -> Result<Vec<u8>, HtmlCodecError> {
    let value = line
        .strip_prefix(prefix)
        .and_then(|value| value.strip_suffix(COMMENT_SUFFIX))
        .filter(|value| !value.is_empty())
        .ok_or(HtmlCodecError::Invalid("metadata comment"))?;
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

fn unhex(value: &str) -> Result<Vec<u8>, HtmlCodecError> {
    if !value.len().is_multiple_of(2)
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(HtmlCodecError::Invalid("metadata encoding"));
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    let mut bytes = value.bytes();
    while let Some(high_byte) = bytes.next() {
        let low_byte = bytes
            .next()
            .ok_or(HtmlCodecError::Invalid("metadata encoding"))?;
        let high = hex_nibble(high_byte).ok_or(HtmlCodecError::Invalid("metadata encoding"))?;
        let low = hex_nibble(low_byte).ok_or(HtmlCodecError::Invalid("metadata encoding"))?;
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
            let tag = format!("h{level}");
            format!("<{tag}>{}</{tag}>", html_text(text))
        }
        DocumentBlock::Paragraph { text, .. } => format!("<p>{}</p>", html_text(text)),
        DocumentBlock::Table { rows, .. } => {
            let mut out = String::from("<table><tbody>");
            for row in rows {
                out.push_str("<tr>");
                for cell in row {
                    out.push_str("<td>");
                    out.push_str(&html_text(cell));
                    out.push_str("</td>");
                }
                out.push_str("</tr>");
            }
            out.push_str("</tbody></table>");
            out
        }
    }
}

fn html_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\n' => out.push_str("<br />"),
            '\t' => out.push_str("&#9;"),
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
                item_id: "doc-html-1".into(),
                revision: 9,
                source_sha256: "b".repeat(64),
            },
            blocks: vec![
                DocumentBlock::Heading {
                    id: "heading-html".into(),
                    level: 2,
                    text: "A <title> & \"quote\"".into(),
                },
                DocumentBlock::Paragraph {
                    id: "paragraph-html".into(),
                    text: "<script>alert('x')</script>\nline & tab\there".into(),
                },
                DocumentBlock::Table {
                    id: "table-html".into(),
                    rows: vec![
                        vec!["<cell>".into(), "a&b".into()],
                        vec!["x".into(), "y".into()],
                    ],
                },
            ],
        }
    }

    #[test]
    fn deterministic_html_roundtrip_preserves_source_and_block_ids() {
        let document = sample();
        let encoded = encode(&document).unwrap();
        assert_eq!(encoded, encode(&document).unwrap());
        let html = std::str::from_utf8(&encoded).unwrap();
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("&amp;"));
        assert!(html.contains("&quot;"));
        assert!(html.contains("&#39;"));
        assert!(!html.contains("<script>"));
        let decoded = decode(&encoded).unwrap();
        assert_eq!(decoded, document);
        assert_eq!(decoded.source, document.source);
    }

    #[test]
    fn decoder_rejects_visible_edits_attributes_scripts_and_bad_nesting() {
        let encoded = encode(&sample()).unwrap();
        let html = String::from_utf8(encoded).unwrap();
        for (from, to) in [
            ("&lt;title&gt;", "changed"),
            ("<h2>", "<h2 class=\"x\">"),
            ("</h2>", "<script>bad</script></h2>"),
            ("</tbody></table>", "</tbody></table><script>bad</script>"),
        ] {
            let changed = html.replacen(from, to, 1);
            assert_ne!(changed, html);
            assert!(matches!(
                decode(changed.as_bytes()),
                Err(HtmlCodecError::Invalid(_))
            ));
        }
    }

    #[test]
    fn decoder_rejects_malformed_metadata_nesting_and_noncanonical_entities() {
        let html = String::from_utf8(encode(&sample()).unwrap()).unwrap();
        let malformed_comment = html.replacen("source:", "source:zz", 1);
        assert!(decode(malformed_comment.as_bytes()).is_err());
        let wrong_block_tag = html.replacen("<h2>", "<h3>", 1);
        assert!(decode(wrong_block_tag.as_bytes()).is_err());
        let upper_entity = html.replace("&amp;", "&#x26;");
        assert!(decode(upper_entity.as_bytes()).is_err());
        let nested = html.replace("<p>", "<p><div>");
        assert!(decode(nested.as_bytes()).is_err());
    }

    #[test]
    fn codec_enforces_input_output_limits_and_ir_validation() {
        let html = encode(&sample()).unwrap();
        assert!(matches!(
            decode(&vec![b'x'; MAX_HTML_BYTES + 1]),
            Err(HtmlCodecError::TooLarge)
        ));
        let mut invalid = sample();
        invalid.blocks.push(invalid.blocks[0].clone());
        assert!(matches!(encode(&invalid), Err(HtmlCodecError::Ir(_))));
        let mut too_many = sample();
        too_many.blocks = (0..=MAX_BLOCKS)
            .map(|index| DocumentBlock::Paragraph {
                id: format!("p{index}"),
                text: "x".into(),
            })
            .collect();
        assert!(encode(&too_many).is_err());
        assert!(!html.is_empty());
    }
}
