# Media IR model slice

`core/ozmad/src/media_ir.rs` defines a bounded version 1 model for a media
source, asset, tracks, time regions, native metadata and derived representations.
The source binding carries provider/item/revision identity and a SHA-256 digest.
Each derivative repeats the source digest and carries its own output digest, so
the relationship binds to exact source bytes.

Privacy metadata is explicit on both the source and every derivative. A
derivative must preserve its owner's scope and may only keep or raise the
source classification (`public`, `owner_scoped`, `personal`, `sensitive`).
These fields describe policy expectations; they do not issue access grants or
prove that a renderer, cache or export path enforces them.

Track and derivative IDs are strictly sorted and unique for canonical
serialization. Time regions require a nonempty interval and positive rational
timebase. Metadata, track count, derivative count and total serialized size are
bounded. The shared vector at [`test-vectors/media-ir-v1.json`](test-vectors/media-ir-v1.json)
pins one canonical digest and source/derivative binding.

The model now includes a bounded widget request and DisplayBinding resolver.
Resolution pins the exact provider/item/revision/source digest and canonical
Media IR digest, validates a requested track and time region against declared
source capabilities, checks normalized fixed-point crop bounds, and selects a
poster, thumbnail, or theme icon only when that fallback is explicitly listed
by the widget. The result records the effective role and derivative provenance;
it does not authorize the source or perform rendering.

The model also exposes `authorize_display_binding`, which checks a resolved
binding against explicit trusted caller scope, disclosure-policy ID, and a
maximum privacy classification. It rechecks the selected source or derivative
against the exact Media IR digest and rejects non-public data for a different
owner scope. It reconstructs the widget request and resolves it again, requiring
the public serialized binding to equal the canonical result; edited effective
roles, fallback flags, and binding versions are denied. The authorization
context must come from an enforcing provider; the helper is a local policy
decision function, not a portable credential or broker route.

This remains model-only. It implements no codecs, capture adapter, physical
thumbnail/transcript generation, cache revocation, external provider
projection, privacy certification, renderer, live-stream admission, or proof
that crop/timing mappings are applied by a client. A source digest proves byte
identity, not origin trust or authorization.
