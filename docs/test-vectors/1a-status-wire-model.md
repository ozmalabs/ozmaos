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
All eight defined values round-trip; all 248 octets with a reserved bit set are
rejected.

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
carrier deadline. No payload bytes were delivered over a real transport.

This still is not the complete 1A gate. The status packet model has no pinned
canonical profile descriptor that binds the mapping digest, direction,
framing, and delivery semantics to the negotiated channel and service
instance. Channel properties and identity are fixture-supplied, and no live
authenticated carrier or independent service-side authorization is qualified.
Complete the pinned descriptor and packet schedule, then run positive and
negative delivery tests over an authenticated carrier. These local models do
not qualify kernel QUIC, 2B, or production policy.
