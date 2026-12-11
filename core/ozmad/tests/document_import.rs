use ozmad::document_import::{import_item_revision, DocumentImportError, DocumentImportFormat};
use ozmad::document_ir::{DocumentBlock, DocumentSource};
use ozmad::ozmafs::ItemValue;
use sha2::{Digest, Sha256};
use std::io::{Cursor, Write};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

const ODT_MIMETYPE: &str = "application/vnd.oasis.opendocument.text";
const ODT_MANIFEST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.3"><manifest:file-entry manifest:full-path="/" manifest:version="1.3" manifest:media-type="application/vnd.oasis.opendocument.text"/><manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/></manifest:manifest>"#;
const DOCX_CONTENT_TYPES: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#;
const DOCX_ROOT_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#;

fn odt_package() -> Vec<u8> {
    let content = r#"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" office:version="1.3"><office:body><office:text><text:h text:outline-level="2">Heading</text:h><text:p>First<text:line-break/>second</text:p></office:text></office:body></office:document-content>"#;
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer
        .start_file(
            "mimetype",
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
        )
        .unwrap();
    writer.write_all(ODT_MIMETYPE.as_bytes()).unwrap();
    for (name, bytes) in [
        ("content.xml", content.as_bytes()),
        ("META-INF/manifest.xml", ODT_MANIFEST.as_bytes()),
    ] {
        writer
            .start_file(name, SimpleFileOptions::default())
            .unwrap();
        writer.write_all(bytes).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn docx_package() -> Vec<u8> {
    let document = r#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>DOCX paragraph</w:t></w:r></w:p></w:body></w:document>"#;
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, bytes) in [
        ("[Content_Types].xml", DOCX_CONTENT_TYPES.as_bytes()),
        ("_rels/.rels", DOCX_ROOT_RELS.as_bytes()),
        ("word/document.xml", document.as_bytes()),
    ] {
        writer
            .start_file(name, SimpleFileOptions::default())
            .unwrap();
        writer.write_all(bytes).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn value(bytes: Vec<u8>, revision: u64) -> ItemValue {
    ItemValue {
        digest: format!("{:x}", Sha256::digest(&bytes)),
        bytes,
        revision,
    }
}

#[test]
fn adapter_dispatches_odt_and_docx_with_exact_provider_source_binding() {
    for (format, item, bytes, expected_block) in [
        (
            DocumentImportFormat::OdtV1,
            "external.odt",
            odt_package(),
            DocumentBlock::Heading {
                id: "odt-block-00000000".into(),
                level: 2,
                text: "Heading".into(),
            },
        ),
        (
            DocumentImportFormat::DocxSubsetV1,
            "external.docx",
            docx_package(),
            DocumentBlock::Paragraph {
                id: "docx-block-00000000".into(),
                text: "DOCX paragraph".into(),
            },
        ),
    ] {
        let original = bytes.clone();
        let document =
            import_item_revision(format, "sqlite-item-store", item, 7, value(bytes, 7)).unwrap();
        assert_eq!(
            document.source,
            DocumentSource {
                provider: "sqlite-item-store".into(),
                item_id: item.into(),
                revision: 7,
                source_sha256: format!("{:x}", Sha256::digest(&original)),
            }
        );
        assert_eq!(document.blocks.first(), Some(&expected_block));
    }
}

#[test]
fn adapter_rejects_revision_or_blob_digest_mismatch_before_import() {
    let bytes = odt_package();
    assert_eq!(
        import_item_revision(
            DocumentImportFormat::OdtV1,
            "local-item-store",
            "doc",
            8,
            value(bytes.clone(), 7),
        )
        .unwrap_err(),
        DocumentImportError::InvalidSourceBinding
    );
    let mut inconsistent = value(bytes, 7);
    inconsistent.digest = "0".repeat(64);
    assert_eq!(
        import_item_revision(
            DocumentImportFormat::OdtV1,
            "local-item-store",
            "doc",
            7,
            inconsistent,
        )
        .unwrap_err(),
        DocumentImportError::InvalidSourceBinding
    );
}
