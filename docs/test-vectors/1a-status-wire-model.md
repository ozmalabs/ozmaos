# 1A status wire and snapshot model vectors

**Status:** local codec and synthetic sequencing model only (`model-tested`).
These vectors do not define an authenticated carrier, negotiated profile binding,
service authorization, or a qualified end-to-end 1A implementation.

The implementation under test is
[`status_profile.rs`](../../core/ozmad/src/status_profile.rs) and
[`model/status_wire_model.rs`](../../core/ozmad/src/model/status_wire_model.rs).
The C ABI golden projection is in
[`wire-vectors-v1.json`](../../sdk/c-abi/contracts/wire-vectors-v1.json).

## `flags-v1`

One payload is exactly one byte. `online` is bit 0, `muted` bit 1, and
`charging` bit 2. Bits 3–7 are reserved and MUST be zero.

| Octet | online | muted | charging | Result |
|---:|:---:|:---:|:---:|---|
| `0x00` | false | false | false | accept |
| `0x01` | true | false | false | accept |
| `0x02` | false | true | false | accept |
| `0x03` | true | true | false | accept |
| `0x04` | false | false | true | accept |
| `0x05` | true | false | true | accept; pinned golden example |
| `0x06` | false | true | true | accept |
| `0x07` | true | true | true | accept |
| `0x08`–`0xff` | — | — | — | reject reserved bits |

The codec also rejects an empty payload and any payload whose length is not one.
An exhaustive 256-octet test accepts bytes 0x00–0x07, checks each corresponding
full reference value against its packed byte and round-trips both directions,
and rejects all 248 bytes with a reserved bit set.

## `indicator-snapshot-v1`

Each synthetic snapshot carries `(generation, sequence, payload)`. The model
accepts an explicit full snapshot to initialize or advance a subscription. An
ordinary received packet cannot change the generation. Within a generation,
the latest sequence wins; an exact duplicate is idempotent, while a conflicting
duplicate, stale sequence, stale generation, or invalid payload is rejected
without changing visible state.

### V1 — latest-state schedule

Start with `(1, 7, 0x01)`, then apply:

| Packet | Expected result | Visible payload |
|---|---|---|
| `(1, 9, 0x05)` | accept | `0x05` |
| `(1, 9, 0x05)` | idempotent duplicate | `0x05` |
| `(1, 8, 0x02)` | reject stale sequence | `0x05` |
| `(0, 99, 0x03)` | reject stale generation | `0x05` |

### V2 — explicit generation reset

Start with `(1, 9, 0x05)`. A regular packet `(2, 10, 0x01)` is rejected because
generation changes require an explicit full snapshot. Then
`begin_generation((2, 1, 0x02))` succeeds and resets sequence to 1 and visible
state to `0x02`. Reopening the same generation is not an advance.

### V3 — malformed handoff is atomic

Start with `(4, 9, 0x05)`. Attempt
`begin_generation((5, 1, 0x08))`. It is rejected for reserved bits; the model
remains at generation 4, sequence 9, payload `0x05`. A corrected full snapshot
`(5, 1, 0x02)` then succeeds, proving the rejected attempt neither exposed
partial state nor consumed the new generation.

## Remaining 1A work

The repository now has a separate `mapping-bootstrap-v1` OFFER/SELECT/CONFIRM/
READY model and a `StatusSubscriptionEndpoint` model that joins status-read
authorization, channel binding, selected-profile checks, and snapshot gating.
The responder becomes payload-ready only after READY is completely emitted;
the initiator becomes ready after receiving it. Focused model tests cover the
positive flow and rejection of status data before READY. The joined local
schedule now pins selection of offered descriptor index 1, accepts the eight
defined status bytes, and retains `0x05` after exact duplicate, stale sequence,
stale generation, reserved-bit, empty-payload, and trailing-payload rejection.
Duplicate, trailing, and oversized control records close the endpoint before
status can be accepted; the local mapping-broker deadline test separately
rejects a record at the exact 30-second deadline. The local broker and QEMU
synthetic-channel probes also consume these pieces.

These are local model checks over fixture-supplied channel context. Timeout
behavior is checked at the broker policy-clock boundary, not by an authenticated
carrier deadline. A separate test-only mutual-TLS loopback fixture binds the
selection to exact canonical JSON bytes in
[`status_mapping_descriptor_v1.json`](../../core/ozmad/tests/fixtures/status_mapping_descriptor_v1.json),
SHA-256
`b78f7dc40b6d5ee98f3bf57a29e9760c2cac2bd55e0d8b4c7353aad8d0f108b4`. The
descriptor pins profile ID/revision, service-to-client direction,
attachment/service/caller scope, u16 big-endian framing, u64 big-endian
generation and sequence, `flags-v1`, ordered reliable latest-state delivery,
and the `org.ozma.status.read` dependency. TLS tests check the 17-byte snapshot
golden encoding for generation 4, sequence 9, and payload `0x05`, and send
records only after READY. The live schedule accepts newer snapshots and an
exact duplicate, rejects conflicting duplicates, stale sequence/generation,
and reserved bits without consuming a sequence, then accepts the corrected
snapshot. Separate live cases reject empty and trailing-length snapshot frames.

The descriptor bytes are now pinned as an SDK development contract at
[`status-mapping-v1.md`](../../sdk/c-abi/contracts/status-mapping-v1.md); a Core
conformance test requires its descriptor octets to match the TLS carrier
fixture and the pinned SHA-256. This still is not the complete 1A gate. TLS
peer identities, binding preface, replay guard, and service authorization
remain test fixtures; they do not establish a production carrier or
independent production service-side authorization. These tests do not qualify
kernel QUIC, 2B, or production policy.
