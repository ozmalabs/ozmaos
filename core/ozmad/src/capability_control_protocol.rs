//! Separate, versioned envelope for the O1 capability worker control surface.
//!
//! This profile deliberately does not add operations to `contracts/broker`
//! protocol v1. It defines independent framing and an accepted-stream serving
//! path with injectable O1 authorizer/handler traits. The request carries only
//! the opaque provider-minted grant token; claims and dispatch authority must
//! be resolved from trusted state.

use crate::broker::{self, BrokerFault, PeerCredentials, StrictJson};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::fd::AsRawFd;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

pub const CAPABILITY_CONTROL_SCHEMA_VERSION: u16 = 2;
pub const MAX_CAPABILITY_CONTROL_FRAME_BYTES: usize = 64 * 1024;
const MAX_REQUEST_ID_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityControlOperation {
    /// Return the selected provider's current enforcement declarations.
    Capabilities,
    Prepare,
    Start,
    Observe,
    Stop,
    Cancel,
    Reconcile,
    Revoke,
}

/// Candidate A4 context fields accepted by O1. The grant is an opaque bearer
/// token minted by the provider; claims are resolved internally and are never
/// accepted from this envelope.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityControlContext {
    pub provider_grant: String,
}

impl std::fmt::Debug for CapabilityControlContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CapabilityControlContext")
            .field("provider_grant", &"[REDACTED]")
            .finish()
    }
}

impl Drop for CapabilityControlContext {
    fn drop(&mut self) {
        self.provider_grant.zeroize();
    }
}

/// Dispatch identifiers select trusted Ozmad state; they do not carry authority.
/// The provider must resolve the selected dispatch and all related identity,
/// leases, grants and artifact data from trusted records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityDispatchTarget {
    pub dispatch_id: String,
}

/// Request profile for the dedicated O1 endpoint. Unknown request payload
/// fields (including signed claims, leases, and launch-handle claims) are rejected.
/// Launch secrets and readiness evidence must use their separate authenticated
/// worker channel; a controller must not assert worker readiness.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityControlRequest {
    pub schema_version: u16,
    pub request_id: String,
    pub operation: CapabilityControlOperation,
    pub context: CapabilityControlContext,
    pub payload: CapabilityDispatchTarget,
}

impl CapabilityControlRequest {
    pub fn validate(&self) -> Result<(), BrokerFault> {
        if self.schema_version != CAPABILITY_CONTROL_SCHEMA_VERSION
            || self.request_id.is_empty()
            || self.request_id.len() > MAX_REQUEST_ID_BYTES
            || !self
                .request_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            || !valid_provider_grant(&self.context.provider_grant)
            || self.payload.dispatch_id.is_empty()
            || self.payload.dispatch_id.len() > MAX_REQUEST_ID_BYTES
            || !self
                .payload
                .dispatch_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        {
            return Err(BrokerFault::InvalidRequest);
        }
        let encoded = serde_json::to_vec(self).map_err(|_| BrokerFault::InvalidRequest)?;
        if encoded.len().saturating_add(4) > MAX_CAPABILITY_CONTROL_FRAME_BYTES {
            return Err(BrokerFault::InvalidRequest);
        }
        Ok(())
    }

    /// Canonical receipt input that binds the complete O1 request without
    /// placing its bearer grant token in a durable receipt journal.
    pub fn receipt_identity_bytes(&self) -> Result<Vec<u8>, BrokerFault> {
        #[derive(Serialize)]
        struct ReceiptContext {
            provider_grant_sha256: String,
        }
        #[derive(Serialize)]
        struct ReceiptRequest<'a> {
            schema_version: u16,
            request_id: &'a str,
            operation: CapabilityControlOperation,
            context: ReceiptContext,
            payload: &'a CapabilityDispatchTarget,
        }
        let token_hash = Sha256::digest(self.context.provider_grant.as_bytes());
        let provider_grant_sha256 = token_hash
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        serde_json::to_vec(&ReceiptRequest {
            schema_version: self.schema_version,
            request_id: &self.request_id,
            operation: self.operation,
            context: ReceiptContext {
                provider_grant_sha256,
            },
            payload: &self.payload,
        })
        .map_err(|_| BrokerFault::InvalidRequest)
    }
}

fn valid_provider_grant(value: &str) -> bool {
    value.len() == 47
        && value.starts_with("pg1_")
        && value[4..]
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityControlResponse {
    pub schema_version: u16,
    pub request_id: String,
    pub result: Result<StrictJson, BrokerFault>,
}

impl CapabilityControlResponse {
    pub fn validate_for(&self, request: &CapabilityControlRequest) -> Result<(), BrokerFault> {
        if self.schema_version != CAPABILITY_CONTROL_SCHEMA_VERSION
            || self.request_id != request.request_id
        {
            return Err(BrokerFault::InvalidRequest);
        }
        let encoded = serde_json::to_vec(self).map_err(|_| BrokerFault::InvalidRequest)?;
        if encoded.len().saturating_add(4) > MAX_CAPABILITY_CONTROL_FRAME_BYTES {
            return Err(BrokerFault::InvalidRequest);
        }
        Ok(())
    }
}

/// O1-specific authorization boundary. Implementations must bind kernel peer
/// credentials to a trusted controller identity and resolve all authority
/// from trusted state; peer credentials or JSON claims alone are insufficient.
pub trait CapabilityControlAuthorizer {
    type Context;

    fn preflight(&mut self, peer: PeerCredentials) -> Result<(), BrokerFault>;
    fn authorize(
        &mut self,
        peer: PeerCredentials,
        request: &CapabilityControlRequest,
    ) -> Result<Self::Context, BrokerFault>;
}

/// O1 handler kept separate from broker v1's `RequestHandler<BrokerRequest>`.
/// Effectful implementations must enforce both controller scope and the
/// provider-verified grant at the effect boundary.
pub trait CapabilityControlHandler<C> {
    fn handle(
        &mut self,
        context: &C,
        request: &CapabilityControlRequest,
    ) -> Result<StrictJson, BrokerFault>;
}

/// Bounded in-process seam for handing O1 requests to the existing runtime
/// owner. The transport captures peer credentials but performs no policy or
/// lifecycle work. The receiver must be polled synchronously by the runtime
/// owner that already owns the workload/coordinator state; do not move it to
/// a second worker thread with copied backend state.
pub struct CapabilityControlRequestSender {
    tx: SyncSender<PendingCapabilityControlRequest>,
}

/// The single mutable consumer side of [`CapabilityControlRequestSender`].
/// Its methods require `&mut self` so one caller serializes requests and their
/// authorization/effects.
pub struct CapabilityControlRequestOwner {
    rx: Receiver<PendingCapabilityControlRequest>,
}

struct PendingCapabilityControlRequest {
    peer: PeerCredentials,
    request: CapabilityControlRequest,
    deadline: Instant,
    reply: SyncSender<CapabilityControlResponse>,
}

/// Result channel for one forwarded request. A dropped client simply drops
/// its receiver; the runtime owner may still finish an already accepted
/// effect, whose durable receipt must make a retry safe.
pub struct CapabilityControlReply {
    rx: Receiver<CapabilityControlResponse>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityControlQueueError {
    InvalidRequest,
    Expired,
    Full,
    Disconnected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityControlQueueBuildError {
    ZeroCapacity,
}

impl CapabilityControlQueueError {
    pub fn broker_fault(self) -> BrokerFault {
        match self {
            Self::InvalidRequest => BrokerFault::InvalidRequest,
            Self::Expired => BrokerFault::Unavailable,
            Self::Full | Self::Disconnected => BrokerFault::Unavailable,
        }
    }
}

/// Construct the bounded forwarding seam. A zero capacity is rejected;
/// callers choose a small finite queue to bound memory and effect latency.
pub fn bounded_runtime_forwarder(
    capacity: usize,
) -> Result<
    (
        CapabilityControlRequestSender,
        CapabilityControlRequestOwner,
    ),
    CapabilityControlQueueBuildError,
> {
    if capacity == 0 {
        return Err(CapabilityControlQueueBuildError::ZeroCapacity);
    }
    let (tx, rx) = mpsc::sync_channel(capacity);
    Ok((
        CapabilityControlRequestSender { tx },
        CapabilityControlRequestOwner { rx },
    ))
}

impl CapabilityControlRequestSender {
    /// Queue a fully framed request with the peer identity captured from the
    /// accepted socket. Full queues fail immediately and cannot cause effects.
    pub fn try_submit(
        &self,
        peer: PeerCredentials,
        request: CapabilityControlRequest,
        deadline: Instant,
    ) -> Result<CapabilityControlReply, CapabilityControlQueueError> {
        request
            .validate()
            .map_err(|_| CapabilityControlQueueError::InvalidRequest)?;
        if Instant::now() >= deadline {
            return Err(CapabilityControlQueueError::Expired);
        }
        let (reply, rx) = mpsc::sync_channel(1);
        let pending = PendingCapabilityControlRequest {
            peer,
            request,
            deadline,
            reply,
        };
        self.tx.try_send(pending).map_err(|error| match error {
            TrySendError::Full(_) => CapabilityControlQueueError::Full,
            TrySendError::Disconnected(_) => CapabilityControlQueueError::Disconnected,
        })?;
        Ok(CapabilityControlReply { rx })
    }
}

impl CapabilityControlReply {
    pub fn recv_timeout(
        &self,
        timeout: Duration,
    ) -> Result<CapabilityControlResponse, RecvTimeoutError> {
        self.rx.recv_timeout(timeout)
    }
}

impl CapabilityControlRequestOwner {
    /// Handle at most one queued request. Call this from the existing runtime
    /// owner loop, alongside its other serialized work. Authorization and the
    /// handler run only here, after the peer credentials have crossed the
    /// queue with the request. Expired queued work is rejected before preflight;
    /// authorization that consumes the remaining budget is rejected before the
    /// handler starts. This cannot cancel a synchronous effect after the handler
    /// starts. The production endpoint therefore also needs durable receipts and
    /// reconcile-after-timeout behavior before it is installed.
    pub fn handle_next<A, H>(
        &mut self,
        timeout: Duration,
        authorizer: &mut A,
        handler: &mut H,
    ) -> Result<(), RecvTimeoutError>
    where
        A: CapabilityControlAuthorizer,
        H: CapabilityControlHandler<A::Context>,
    {
        let pending = self.rx.recv_timeout(timeout)?;
        let request_id = pending.request.request_id.clone();
        let result = if Instant::now() >= pending.deadline {
            Err(BrokerFault::Unavailable)
        } else {
            match pending.request.validate() {
                Ok(()) => match authorizer.preflight(pending.peer) {
                    Ok(()) => match authorizer.authorize(pending.peer, &pending.request) {
                        Ok(context) if Instant::now() < pending.deadline => {
                            handler.handle(&context, &pending.request)
                        }
                        Ok(_) => Err(BrokerFault::Unavailable),
                        Err(fault) => Err(fault),
                    },
                    Err(fault) => Err(fault),
                },
                Err(fault) => Err(fault),
            }
        };
        let response = CapabilityControlResponse {
            schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
            request_id,
            result,
        };
        // A disconnected or timed-out caller cannot cancel an effect already
        // started by the runtime owner. Durable receipts and reconciliation
        // are required before the production endpoint is installed.
        let _ = pending.reply.send(response);
        Ok(())
    }
}

/// Serve one O1 request on an accepted Unix stream with an absolute receive
/// and send deadline. This uses shared bounded framing and peer credentials,
/// while keeping O1 authorization and its schema independent of broker v1.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn serve_one_with_timeout<A, H>(
    stream: &mut UnixStream,
    timeout: Duration,
    authorizer: &mut A,
    handler: &mut H,
) -> io::Result<()>
where
    A: CapabilityControlAuthorizer,
    H: CapabilityControlHandler<A::Context>,
{
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "timeout is too large"))?;
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "timeout must be positive",
        ));
    }
    let peer = broker::peer_credentials(stream.as_raw_fd())?;
    authorizer
        .preflight(peer)
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "O1 peer rejected"))?;
    let request: CapabilityControlRequest =
        broker::read_json_frame_until(stream, deadline, MAX_CAPABILITY_CONTROL_FRAME_BYTES - 4)?;
    let request_id = request.request_id.clone();
    let result = match request.validate() {
        Ok(()) => match authorizer.authorize(peer, &request) {
            Ok(context) => handler.handle(&context, &request),
            Err(fault) => Err(fault),
        },
        Err(fault) => Err(fault),
    };
    let response = CapabilityControlResponse {
        schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
        request_id,
        result,
    };
    response
        .validate_for(&request)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid O1 response"))?;
    broker::write_json_frame_until(
        stream,
        &response,
        deadline,
        MAX_CAPABILITY_CONTROL_FRAME_BYTES - 4,
    )
}

/// Receive one O1 request on a transport thread, capture its kernel peer
/// credentials, and forward the typed request to the runtime-owner queue.
/// Authorization and effects run only when that owner calls
/// [`CapabilityControlRequestOwner::handle_next`]. This function deliberately
/// does not install or create a second owner.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn serve_one_forwarded_with_timeout(
    stream: &mut UnixStream,
    timeout: Duration,
    forwarder: &CapabilityControlRequestSender,
) -> io::Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "timeout is too large"))?;
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "timeout must be positive",
        ));
    }
    let peer = broker::peer_credentials(stream.as_raw_fd())?;
    let request: CapabilityControlRequest =
        broker::read_json_frame_until(stream, deadline, MAX_CAPABILITY_CONTROL_FRAME_BYTES - 4)?;
    let request_id = request.request_id.clone();
    let result = match request.validate() {
        Err(fault) => Err(fault),
        Ok(()) => match forwarder.try_submit(peer, request.clone(), deadline) {
            Err(error) => Err(error.broker_fault()),
            Ok(reply) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                match reply.recv_timeout(remaining) {
                    Ok(response) => {
                        response.validate_for(&request).map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "runtime owner returned mismatched O1 response",
                            )
                        })?;
                        response.result
                    }
                    Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {
                        Err(BrokerFault::Unavailable)
                    }
                }
            }
        },
    };
    let response = CapabilityControlResponse {
        schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
        request_id,
        result,
    };
    broker::write_json_frame_until(
        stream,
        &response,
        deadline,
        MAX_CAPABILITY_CONTROL_FRAME_BYTES - 4,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::Cell;
    use std::cell::RefCell;
    use std::rc::Rc;

    fn request(dispatch_id: &str) -> CapabilityControlRequest {
        CapabilityControlRequest {
            context: crate::capability_control_protocol::CapabilityControlContext {
                provider_grant: format!("pg1_{}", "A".repeat(43)),
            },
            schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
            request_id: "o1.start.1".into(),
            operation: CapabilityControlOperation::Start,
            payload: CapabilityDispatchTarget {
                dispatch_id: dispatch_id.into(),
            },
        }
    }

    struct RuntimeOwnerAuthorizer {
        allowed_uid: u32,
        preflight_calls: Option<Rc<Cell<usize>>>,
    }

    impl CapabilityControlAuthorizer for RuntimeOwnerAuthorizer {
        type Context = PeerCredentials;

        fn preflight(&mut self, peer: PeerCredentials) -> Result<(), BrokerFault> {
            if let Some(calls) = &self.preflight_calls {
                calls.set(calls.get() + 1);
            }
            if peer.uid == self.allowed_uid {
                Ok(())
            } else {
                Err(BrokerFault::Denied)
            }
        }

        fn authorize(
            &mut self,
            peer: PeerCredentials,
            _: &CapabilityControlRequest,
        ) -> Result<Self::Context, BrokerFault> {
            Ok(peer)
        }
    }

    struct OrderedHandler(Rc<RefCell<Vec<String>>>);

    impl CapabilityControlHandler<PeerCredentials> for OrderedHandler {
        fn handle(
            &mut self,
            peer: &PeerCredentials,
            request: &CapabilityControlRequest,
        ) -> Result<StrictJson, BrokerFault> {
            self.0.borrow_mut().push(request.request_id.clone());
            Ok(StrictJson(json!({"uid": peer.uid})))
        }
    }

    fn peer(pid: u32, uid: u32) -> PeerCredentials {
        PeerCredentials { pid, uid, gid: uid }
    }

    fn future_deadline() -> Instant {
        Instant::now() + Duration::from_secs(1)
    }

    fn request_with_id(request_id: &str) -> CapabilityControlRequest {
        CapabilityControlRequest {
            context: crate::capability_control_protocol::CapabilityControlContext {
                provider_grant: format!("pg1_{}", "A".repeat(43)),
            },
            request_id: request_id.into(),
            ..request("dispatch-1")
        }
    }

    #[test]
    fn bounded_forwarder_preserves_peer_and_serializes_owner_effects() {
        let (sender, mut owner) = bounded_runtime_forwarder(2).unwrap();
        let first = sender
            .try_submit(peer(11, 7), request_with_id("first"), future_deadline())
            .unwrap();
        let second = sender
            .try_submit(peer(12, 7), request_with_id("second"), future_deadline())
            .unwrap();
        assert!(matches!(
            sender.try_submit(peer(13, 7), request_with_id("overflow"), future_deadline()),
            Err(CapabilityControlQueueError::Full)
        ));

        let order = Rc::new(RefCell::new(Vec::new()));
        let mut authorizer = RuntimeOwnerAuthorizer {
            allowed_uid: 7,
            preflight_calls: None,
        };
        let mut handler = OrderedHandler(Rc::clone(&order));
        owner
            .handle_next(Duration::ZERO, &mut authorizer, &mut handler)
            .unwrap();
        owner
            .handle_next(Duration::ZERO, &mut authorizer, &mut handler)
            .unwrap();

        assert_eq!(&*order.borrow(), &["first", "second"]);
        assert_eq!(
            first.recv_timeout(Duration::ZERO).unwrap().result,
            Ok(StrictJson(json!({"uid": 7})))
        );
        assert_eq!(
            second.recv_timeout(Duration::ZERO).unwrap().result,
            Ok(StrictJson(json!({"uid": 7})))
        );
    }

    #[test]
    fn bounded_forwarder_rejects_zero_capacity() {
        assert!(matches!(
            bounded_runtime_forwarder(0),
            Err(CapabilityControlQueueBuildError::ZeroCapacity)
        ));
    }

    #[test]
    fn bounded_forwarder_fails_closed_on_denial_and_disconnected_owner() {
        let (sender, mut owner) = bounded_runtime_forwarder(1).unwrap();
        let denied = sender
            .try_submit(peer(11, 99), request_with_id("denied"), future_deadline())
            .unwrap();
        let order = Rc::new(RefCell::new(Vec::new()));
        let mut authorizer = RuntimeOwnerAuthorizer {
            allowed_uid: 7,
            preflight_calls: None,
        };
        let mut handler = OrderedHandler(Rc::clone(&order));
        owner
            .handle_next(Duration::ZERO, &mut authorizer, &mut handler)
            .unwrap();
        assert_eq!(
            denied.recv_timeout(Duration::ZERO).unwrap().result,
            Err(BrokerFault::Denied)
        );
        assert!(order.borrow().is_empty());

        let (sender, owner) = bounded_runtime_forwarder(1).unwrap();
        drop(owner);
        assert!(matches!(
            sender.try_submit(peer(11, 7), request_with_id("no-owner"), future_deadline()),
            Err(CapabilityControlQueueError::Disconnected)
        ));
    }

    #[test]
    fn client_disconnect_does_not_cancel_an_already_queued_owner_effect() {
        let (sender, mut owner) = bounded_runtime_forwarder(1).unwrap();
        let reply = sender
            .try_submit(
                peer(11, 7),
                request_with_id("client-gone"),
                future_deadline(),
            )
            .unwrap();
        drop(reply);

        let order = Rc::new(RefCell::new(Vec::new()));
        let mut authorizer = RuntimeOwnerAuthorizer {
            allowed_uid: 7,
            preflight_calls: None,
        };
        let mut handler = OrderedHandler(Rc::clone(&order));
        owner
            .handle_next(Duration::ZERO, &mut authorizer, &mut handler)
            .unwrap();

        assert_eq!(&*order.borrow(), &["client-gone"]);
    }

    #[test]
    fn expired_queued_request_is_rejected_before_authorization_or_effect() {
        let (sender, mut owner) = bounded_runtime_forwarder(1).unwrap();
        let reply = sender
            .try_submit(
                peer(11, 7),
                request_with_id("expired"),
                Instant::now() + Duration::from_millis(10),
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(20));

        let order = Rc::new(RefCell::new(Vec::new()));
        let preflight_calls = Rc::new(Cell::new(0));
        let mut authorizer = RuntimeOwnerAuthorizer {
            allowed_uid: 7,
            preflight_calls: Some(Rc::clone(&preflight_calls)),
        };
        let mut handler = OrderedHandler(Rc::clone(&order));
        owner
            .handle_next(Duration::ZERO, &mut authorizer, &mut handler)
            .unwrap();

        assert_eq!(
            reply.recv_timeout(Duration::ZERO).unwrap().result,
            Err(BrokerFault::Unavailable)
        );
        assert_eq!(preflight_calls.get(), 0);
        assert!(order.borrow().is_empty());
    }

    #[test]
    fn profile_is_independently_versioned_bounded_and_rejects_bad_ids() {
        assert_eq!(CAPABILITY_CONTROL_SCHEMA_VERSION, 2);
        assert!(request("d1").validate().is_ok());
        assert!(format!("{:?}", request("d1")).contains("[REDACTED]"));
        let receipt_bytes = request("d1").receipt_identity_bytes().unwrap();
        assert!(!String::from_utf8(receipt_bytes)
            .unwrap()
            .contains(&"A".repeat(43)));

        let mut invalid_grant = request("d1");
        invalid_grant.context.provider_grant = "signed-claims-are-not-a-grant".into();
        assert_eq!(invalid_grant.validate(), Err(BrokerFault::InvalidRequest));

        let mut wrong_version = request("d1");
        wrong_version.schema_version = CAPABILITY_CONTROL_SCHEMA_VERSION + 1;
        assert_eq!(wrong_version.validate(), Err(BrokerFault::InvalidRequest));

        let mut invalid_id = request("d1");
        invalid_id.request_id = "bad/id".into();
        assert_eq!(invalid_id.validate(), Err(BrokerFault::InvalidRequest));

        let oversized = request(&"x".repeat(MAX_REQUEST_ID_BYTES + 1));
        assert_eq!(oversized.validate(), Err(BrokerFault::InvalidRequest));

        let capabilities = CapabilityControlRequest {
            context: crate::capability_control_protocol::CapabilityControlContext {
                provider_grant: format!("pg1_{}", "A".repeat(43)),
            },
            operation: CapabilityControlOperation::Capabilities,
            ..request("d1")
        };
        assert_eq!(
            serde_json::to_value(capabilities).unwrap()["operation"],
            "capabilities"
        );
    }

    #[test]
    fn strict_payload_rejects_nested_duplicate_keys_and_unknown_envelope_fields() {
        let grant = format!("pg1_{}", "A".repeat(43));
        let duplicate = format!(
            r#"{{"schema_version":2,"request_id":"r1","operation":"start","context":{{"provider_grant":"{grant}"}},"payload":{{"dispatch_id":"d1","dispatch_id":"d2"}}}}"#
        );
        assert!(serde_json::from_str::<CapabilityControlRequest>(&duplicate).is_err());

        let unknown = format!(
            r#"{{"schema_version":2,"request_id":"r1","operation":"start","context":{{"provider_grant":"{grant}","controller":"claimed"}},"payload":{{"dispatch_id":"d1"}}}}"#
        );
        assert!(serde_json::from_str::<CapabilityControlRequest>(&unknown).is_err());

        let claimed_readiness = format!(
            r#"{{"schema_version":2,"request_id":"r1","operation":"readiness","context":{{"provider_grant":"pg1_{}"}},"payload":{{"dispatch_id":"d1"}}}}"#,
            "A".repeat(43)
        );
        assert!(serde_json::from_str::<CapabilityControlRequest>(&claimed_readiness).is_err());
    }

    #[test]
    fn response_is_bound_to_exact_request_id_and_version() {
        let request = request("d1");
        let response = CapabilityControlResponse {
            schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
            request_id: request.request_id.clone(),
            result: Ok(StrictJson(json!({"accepted": true}))),
        };
        assert!(response.validate_for(&request).is_ok());

        let mut wrong_id = response.clone();
        wrong_id.request_id = "other".into();
        assert_eq!(
            wrong_id.validate_for(&request),
            Err(BrokerFault::InvalidRequest)
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn forwarded_socket_request_runs_on_runtime_owner_and_returns_typed_reply() {
        use std::os::unix::net::UnixStream;
        use std::thread;

        let (mut server_stream, mut client_stream) = UnixStream::pair().unwrap();
        let (sender, mut owner) = bounded_runtime_forwarder(1).unwrap();
        let server = thread::spawn(move || {
            serve_one_forwarded_with_timeout(&mut server_stream, Duration::from_secs(2), &sender)
        });
        broker::write_json_frame_until(
            &mut client_stream,
            &request_with_id("forwarded"),
            Instant::now() + Duration::from_secs(1),
            MAX_CAPABILITY_CONTROL_FRAME_BYTES - 4,
        )
        .unwrap();

        let order = Rc::new(RefCell::new(Vec::new()));
        let mut authorizer = RuntimeOwnerAuthorizer {
            allowed_uid: unsafe { libc::geteuid() },
            preflight_calls: None,
        };
        let mut handler = OrderedHandler(Rc::clone(&order));
        owner
            .handle_next(Duration::from_secs(1), &mut authorizer, &mut handler)
            .unwrap();
        server.join().unwrap().unwrap();

        let response: CapabilityControlResponse = broker::read_json_frame_until(
            &mut client_stream,
            Instant::now() + Duration::from_secs(1),
            MAX_CAPABILITY_CONTROL_FRAME_BYTES - 4,
        )
        .unwrap();
        assert_eq!(response.request_id, "forwarded");
        assert_eq!(
            response.result,
            Ok(StrictJson(json!({"uid": unsafe { libc::geteuid() }})))
        );
        assert_eq!(&*order.borrow(), &["forwarded"]);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn separate_o1_transport_authorizes_peer_before_handler() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        struct Authorizer;
        impl CapabilityControlAuthorizer for Authorizer {
            type Context = u32;

            fn preflight(&mut self, peer: PeerCredentials) -> Result<(), BrokerFault> {
                if peer.uid == unsafe { libc::geteuid() } {
                    Ok(())
                } else {
                    Err(BrokerFault::Denied)
                }
            }

            fn authorize(
                &mut self,
                peer: PeerCredentials,
                _: &CapabilityControlRequest,
            ) -> Result<Self::Context, BrokerFault> {
                Ok(peer.uid)
            }
        }

        struct Handler;
        impl CapabilityControlHandler<u32> for Handler {
            fn handle(
                &mut self,
                uid: &u32,
                _: &CapabilityControlRequest,
            ) -> Result<StrictJson, BrokerFault> {
                Ok(StrictJson(json!({"authorized_uid": uid})))
            }
        }

        let (mut client, mut server) = UnixStream::pair().unwrap();
        let request = request("dispatch-1");
        let body = serde_json::to_vec(&request).unwrap();
        client
            .write_all(&(body.len() as u32).to_be_bytes())
            .unwrap();
        client.write_all(&body).unwrap();

        serve_one_with_timeout(
            &mut server,
            Duration::from_secs(1),
            &mut Authorizer,
            &mut Handler,
        )
        .unwrap();

        let mut prefix = [0; 4];
        client.read_exact(&mut prefix).unwrap();
        let mut body = vec![0; u32::from_be_bytes(prefix) as usize];
        client.read_exact(&mut body).unwrap();
        let response: CapabilityControlResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(response.request_id, request.request_id);
        assert_eq!(
            response.result,
            Ok(StrictJson(
                json!({"authorized_uid": unsafe { libc::geteuid() }})
            ))
        );
    }
}
