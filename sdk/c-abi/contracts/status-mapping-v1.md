# Status mapping descriptor v1

This SDK fixture pins the dashboard status mapping descriptor consumed by the
local Core test carrier. The exact JSON octets in
[`status-mapping-descriptor-v1.json`](status-mapping-descriptor-v1.json) are
the mapping-bootstrap profile identity; implementations hash those bytes and
must not reserialize the JSON before computing the profile key.

The descriptor binds `org.ozma.indicators` revision 1 to the
`org.ozma.status.read` capability. Delivery is service-to-client, ordered,
reliable, latest-state snapshot. The mapping scope includes attachment,
service instance, and caller. Each record has a u16 big-endian length prefix
and at most 17 payload bytes: u64 big-endian generation, u64 big-endian
sequence, and the one-byte `flags-v1` payload.

This is an SDK development contract fixture. It defines wire and mapping
identity only; it does not authenticate a carrier, authorize the service,
establish production profile governance, or qualify kernel QUIC.
