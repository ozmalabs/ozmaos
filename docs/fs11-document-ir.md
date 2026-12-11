# FS11 Document IR scaffold

`core/ozmad/src/document_ir.rs` defines a bounded v1 projection for headings,
plain text paragraphs, and rectangular tables. Each block has a unique stable
ID. The source tuple records provider, item ID, immutable revision, and the
source item's SHA-256 so a projection cannot be mistaken for an unbound current
document.

The model caps the canonical JSON document at 1 MiB, blocks at 4,096, text at
64 KiB per field, tables at 4,096 rows by 128 columns, and total table cells at
65,536. Aggregate UTF-8 string bytes are capped at 128 KiB before canonical
serialization, so validation rejects oversized structures before building a
large encoded buffer. Unknown fields, repeated block IDs, malformed source digests, ragged
tables, invalid heading levels, and disallowed control characters are
rejected. V1 canonical bytes use the fixed struct and enum field order over
only strings, arrays, and bounded integers; the resulting SHA-256 includes the
source provenance and revision.

The shared [`document-ir-v1.json`](test-vectors/document-ir-v1.json) vector
pins one document's structure, canonical bytes, and digest. Focused Rust tests
check the vector, malformed cases, unknown fields, and the byte bound.

`core/ozmad/src/document_markdown.rs` adds a bounded deterministic codec for
the IR v1 subset. It emits readable headings, paragraphs, and tables with
private HTML comments carrying exact source provenance and block records.
Decoding accepts only that canonical dialect, validates the embedded IR, and
requires the rendered Markdown to match the metadata. Source provider, item,
revision, SHA-256, and stable block IDs therefore survive a round trip; edits
to the visible text cannot silently diverge from the bound projection. The
codec caps input/output at 4 MiB and uses explicit escaping for markup, tables,
line breaks, and empty paragraphs. Tests cover deterministic roundtrip,
source/block identity, altered rendering, malformed metadata, unknown fields,
and oversize input.

`core/ozmad/src/document_html.rs` adds a second bounded deterministic codec
for the same IR v1 subset. It emits heading, paragraph, and rectangular-table
elements with private comments carrying exact source and block records. Text is
escaped, and decoding accepts only the exact canonical output: attributes,
scripts, malformed nesting, alternate entities, metadata/display disagreement,
unknown fields, and oversized inputs are rejected. Four focused tests cover
roundtrip provenance, escaping, adversarial HTML, and bounds. This is a
restricted interchange dialect, not a general HTML parser or importer.

`core/ozmad/src/document_docx.rs` adds a restricted OOXML DOCX package codec.
Export writes a deterministic minimal three-part ZIP package containing the
canonical IR in an ignorable Ozma namespace attribute and renders the same
headings, paragraphs, and tables as WordprocessingML. `decode` accepts only
that exact package dialect and preserves its embedded source/block identity.
`import_subset` accepts a minimal three-part package with canonical content
types and root relationships, parses the `w:` WordprocessingML namespace, and
binds caller-supplied provider/item/revision metadata to the exact input
SHA-256. Imported block IDs are stable positions within that immutable source
revision. This entry point rejects Ozma-marked exports (use `decode` to retain
their original provenance) and rejects extra package parts, styles/numbering
support files, relationships, comments, tracked changes, fields, links, images,
lists, custom paragraph styles, run formatting, merged/layout tables, and
nonempty section formatting. It does not silently discard these constructs.
Import also rejects unsupported WordprocessingML attributes and unused
namespace declarations instead of silently dropping them; the supported
`xml:space="preserve"` attribute on text remains accepted.
ZIP input is capped at 8 MiB, aggregate expanded XML at 8 MiB, and each part at
6 MiB. Five focused tests cover deterministic roundtrip, a plain external
paragraph/heading/table import, unsupported/edit rejection, source binding,
and bounds/invalid metadata. This is a narrow OOXML subset, not a general Word
importer or a claim that Word preserves private metadata on save.

`core/ozmad/src/document_odt.rs` adds a bounded ODT package codec for the same
IR subset. The generated OpenDocument package puts the uncompressed `mimetype`
first, includes a strict manifest and content part, and renders headings,
paragraphs, line breaks, tabs, spaces, and rectangular tables. It embeds the
canonical source-bound IR as private metadata. Decode checks ZIP part order,
part count, expanded size, manifest, and an exact canonical re-render before
returning the IR. `import_subset` accepts a minimal external package with the
exact supported manifest and only `office:text`, heading, paragraph, plain
text break/space, and rectangular table constructs. The importer binds the
caller-supplied provider/item/revision to the exact input package SHA-256 and
assigns stable block IDs by position within that immutable revision. Extra
parts, styles/spans, nested namespaces, unsupported elements, malformed
structure, and digest mismatch are rejected. The subset importer intentionally
does not preserve formatting, styles, comments, tracked changes, links, images,
or arbitrary ODT package metadata. No third-party editor roundtrip behavior or
native document feature preservation is claimed. Tests cover deterministic
roundtrip, external import/source binding, tampering, unsupported parts, and
size bounds.

`core/ozmad/src/document_loss.rs` compares two valid IR projections using
canonical document and block digests. It reports sorted preserved, changed,
missing, and added block IDs, plus whether source provenance is unchanged;
it also reports whether shared blocks retain their relative order, while
ignoring insertions and removals when comparing that order. Document text is
not copied into the report. This gives future provider codecs a stable way to
surface detectable projection loss without implying native features were
parsed or preserved.

`core/ozmad/src/document_import.rs` is the read-only broker/provider adapter
seam. It consumes an `ItemValue` already returned by the normal authorized
provider path plus trusted provider/item identity and the exact requested
revision. It checks the returned revision and recomputes the blob digest before
dispatching an explicit ODT or restricted DOCX format to the corresponding
subset importer. The returned `DocumentIr` carries that exact source tuple and
digest. This module grants no read authority and performs no store mutation.
The existing `OzmaFsGet` wire operation remains unchanged; `BrokerServices` does
not yet expose a document projection route, so runtime clients cannot request
this adapter through the broker yet. A future SDK-owned operation/contract can
compose it after the ordinary read authorization gate.

`NativeEditorOpen::document_projection` composes this adapter with an existing
editor tab. It projects the exact bytes and revision retained by the authorized
open lease, including after a clean follow to a newer revision, and refuses to
label an unsaved dirty buffer as persisted source content. The caller supplies
the trusted provider identifier. This gives an in-process editor integration
point; it does not expose a broker operation or add read authority.

`NativeEditorOpen::document_heading_index` builds an in-memory navigation
outline from that source-bound projection. Each entry carries the stable IR
block ID, heading level, and text; the index binds both the exact source tuple
and canonical Document IR digest. A tab can resolve a heading anchor only
when its current source tuple matches the revision used to build the index.
This is a per-document outline, not a persistent or cross-document search
index.

These codecs preserve only headings, plain text paragraphs, and rectangular
tables represented by IR v1. There is still no workspace source adapter,
broker projection route, persistent/cross-document revision-scoped index, comment or
tracked-change preservation, or native-format loss detection. The report only
compares two IR values; it cannot discover features omitted before conversion.
The vector and tests do not qualify persistence, authorization, or native
document semantics.
