# Offline mesh enrollment compatibility model

`core/ozmad/src/mesh_enrollment_protocol.rs` implements a local development
scaffold for one enrollment exchange. A node signs its request identifier,
identity key, sorted protocol versions, sorted capability offers, and nonce.
An offline development authority verifies that offer, selects the highest
common protocol version, intersects capabilities, and signs a bounded
credential with identity and validity fields. The verifier checks both
signatures, request and identity binding, negotiated-version compatibility,
capability containment, and validity.

The tests use deterministic development seeds and adversarially alter offers,
requests, negotiated versions, capabilities, common-version availability, and
expiry. A single-writer local journal is bound to the development authority key
and `(node_id, request_id)`. It persists the original signed credential before
returning it, so an exact retry after reopen returns the same response. Changed
offer bodies conflict, expired offers are stale, and a different issuer key
cannot open the journal. Atomic replacement and directory synchronization
protect the local record; tests cover process loss after commit and an orphan
temporary file from a pre-rename crash.

This model does not define or implement Ozma's external wire protocol. It has no
network transport, controller discovery, mutual TLS, authority identity
provenance, distributed nonce/replay protection, revocation integration, X.509
certificate chain, credential installation, or production certificate
issuance. The signed credential is a local test artifact, not a
qualified membership certificate. The replay journal is local to one issuer
and one durable filesystem; it does not coordinate replay protection across
authority replicas or nodes, resist filesystem rollback, or provide distributed
replay guarantees. A protocol version overlap here proves only the model's
deterministic negotiation behavior.
