# Task 0D: mapping bootstrap v1 model vectors

**Status:** local Rust control/state-machine evidence only. The pinned SDK
contract source is `ozma-sdk` commit `5a99252`,
`spec/prose/protocol/mapping-bootstrap-v1.md` (SHA-256
`1eff91520a0134f6082db6fdf1307292a7198a9623a638f8653c5c685f13d9b9`). The
model does not implement a carrier, peer authentication, independent
service/caller proof, or status payload delivery. Its `ChannelContext` fields
and profile admissions are supplied by a trusted local policy seam; they are
not cryptographic evidence or production policy.

The implementation is
[`mapping_bootstrap.rs`](../../core/ozmad/src/model/mapping_bootstrap.rs).
It hashes immutable descriptor octets directly with SHA-256, encodes and
decodes the SDK's `OZMB` v1 control records, checks offer bounds and profile
uniqueness, enforces turn/index matching, rechecks local admission before
CONFIRM/READY, and exposes payload readiness only after the handshake is
complete. The responder remains inactive until its carrier reports that the
complete READY record was sent. Closing the modeled channel retires the
binding.

The local context tuple also has a domain-separated `ChannelBindingKey` over
length-prefixed attachment, service-instance, and caller-scope identifiers.
Context identifiers are capped at 256 UTF-8 bytes and reject control
characters before bootstrap begins. The focused vector changes each identifier
independently and confirms that every scope change produces a different key.
This gives carrier adapters a canonical value to compare against independently
authenticated peer context. The model does not transport or authenticate that
peer context, so the key is not a peer-binding proof.

`mapping_bootstrap_broker.rs` adds a local `mapping_bootstrap` request handler
that can be explicitly attached to `BrokerServices`. It derives attachment,
service, and caller identifiers from trusted session context through its policy
adapter, requires the typed `org.ozma.mapping.bootstrap` manifest capability
and local operation grant, caps records at 521 bytes, and expires a control
exchange after 30 seconds. Composition tests relay records through a synthetic
local peer and cover exact-profile negotiation, operation denial before OFFER,
caller-binding mismatch, and replay conflict. This handler tracks local control
state only; returning a response does not prove record delivery, and the default
Supervisor does not attach it.

## Exact second-profile vector

The offer carries two synthetic keys, `11` repeated 32 times and `22` repeated
32 times. The responder currently admits only the second key. Expected control
records, in order, are:

```text
4f5a4d4201010041 02 [11 × 32] [22 × 32]
4f5a4d4201020001 01
4f5a4d4201030001 01
4f5a4d4201040001 01
```

The test asserts those exact bytes and proves neither peer enables payload use
before the corresponding READY activation boundary.

## Negative cases covered by the model tests

- No common admitted profile emits empty REJECT and never activates payload.
- Incomplete channel preconditions and an empty offer are denied before OFFER.
- More than 16 or duplicate offered keys are rejected.
- Out-of-range selection, malformed framing, wrong turn and trailing bytes
  close the modeled exchange.
- Oversized record payload is rejected above the SDK's 513-byte bound.
- Initiator and responder admission revocation between SELECT and CONFIRM/READY
  prevents activation.
- Responder admission revocation after READY is created but before the carrier
  reports its complete write prevents activation at `ready_sent()`.
- Channel closure retires a previously activated modeled binding.
- Channel-binding keys are deterministic, domain-separated, and change when
  attachment, service instance, or caller scope changes; unbounded/control
  identifiers are rejected before OFFER.

These tests do not prove the channel fields are true or mutually bound across
endpoints. They do not establish a carrier, attachment/service/caller binding,
successful writes, timeout behavior, concurrency limits, service authority,
zero status payload delivery on failed authentication, or 1A conformance.
The local handler treats the 30-second deadline as exclusive: a record at or
after the deadline expires the exchange. This is checked against the policy
clock; it is not a transport deadline or an authenticated channel claim.
