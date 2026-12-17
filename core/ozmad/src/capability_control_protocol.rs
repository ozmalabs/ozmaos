//! Separate, versioned envelope for the O1 capability worker control surface.
//!
//! This profile deliberately does not add operations to `contracts/broker`
//! protocol v1. It defines independent framing and an accepted-stream serving
//! path with injectable O1 authorizer/handler traits. O1 control-authorization
//! selectors and opaque tokens cross the boundary; claims and dispatch
//! authority must be resolved from trusted state. A4 `provider_grant` is a
//! separate credential for capability effects at domain providers.

#[cfg(test)]
use crate::broker::PeerCredentials;
use crate::broker::{self, AuthenticatedPeerCredentials, BrokerFault, StrictJson};
use crate::capability_dispatch::QualifiedRef;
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

pub const CAPABILITY_CONTROL_SCHEMA_VERSION: u16 = 3;
pub const O1_GRANT_ISSUE_SCHEMA_VERSION: u16 = 1;
pub const MAX_CAPABILITY_CONTROL_FRAME_BYTES: usize = 64 * 1024;
const MAX_REQUEST_ID_BYTES: usize = 128;
const MAX_O1_GRANT_TTL_MS: u64 = 30_000;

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

/// Controller-to-Ozmad lifecycle authorization. This is a distinct O1
/// credential profile: it is not the A4 `provider_grant` used by a capability
/// to authorize effects at a domain provider. Provider identities select
/// tokens and do not convey authority; the O1 authorizer must resolve and
/// verify each token against trusted Ozmad state.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityControlContext {
    pub ozmad_control_authorization: OzmadControlAuthorizationContext,
}

impl std::fmt::Debug for CapabilityControlContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CapabilityControlContext")
            .field(
                "ozmad_control_authorization",
                &self.ozmad_control_authorization,
            )
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OzmadControlAuthorizationContext {
    pub version: u16,
    pub grants: Vec<OzmadControlAuthorizationEntry>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OzmadControlAuthorizationEntry {
    pub provider: QualifiedRef,
    pub token: String,
}

impl std::fmt::Debug for OzmadControlAuthorizationContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OzmadControlAuthorizationContext")
            .field("version", &self.version)
            .field("grants", &self.grants)
            .finish()
    }
}

impl std::fmt::Debug for OzmadControlAuthorizationEntry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OzmadControlAuthorizationEntry")
            .field("provider", &self.provider)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

impl Drop for OzmadControlAuthorizationEntry {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

impl OzmadControlAuthorizationContext {
    pub fn validate(&self) -> Result<(), BrokerFault> {
        use std::collections::BTreeSet;
        if self.version != 1 || self.grants.is_empty() || self.grants.len() > 64 {
            return Err(BrokerFault::InvalidRequest);
        }
        let mut providers = BTreeSet::new();
        for grant in &self.grants {
            grant
                .provider
                .validate()
                .map_err(|_| BrokerFault::InvalidRequest)?;
            if !valid_ozmad_control_authorization(&grant.token)
                || !providers.insert((&grant.provider.mesh, &grant.provider.id))
            {
                return Err(BrokerFault::InvalidRequest);
            }
        }
        Ok(())
    }

    /// Resolve exactly one opaque token for the provider identified by trusted
    /// local configuration. A selector never authenticates that provider.
    pub fn token_for_provider(&self, provider: &QualifiedRef) -> Result<&str, BrokerFault> {
        self.validate()?;
        let mut matches = self
            .grants
            .iter()
            .filter(|grant| &grant.provider == provider);
        let token = matches.next().ok_or(BrokerFault::Denied)?;
        if matches.next().is_some() {
            return Err(BrokerFault::Denied);
        }
        Ok(&token.token)
    }

    #[cfg(any(test, feature = "qemu-smoke"))]
    #[cfg(test)]
    pub(crate) fn test_context() -> Self {
        Self {
            version: 1,
            grants: vec![OzmadControlAuthorizationEntry {
                provider: QualifiedRef {
                    mesh: "test-mesh".into(),
                    id: "test-provider".into(),
                },
                token: format!("ozc1_{}", "A".repeat(43)),
            }],
        }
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
            || self.context.ozmad_control_authorization.validate().is_err()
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
    /// placing its bearer control-authorization token in a durable receipt journal.
    pub fn receipt_identity_bytes(&self) -> Result<Vec<u8>, BrokerFault> {
        #[derive(Serialize)]
        struct ReceiptContext<'a> {
            version: u16,
            ozmad_control_authorization: Vec<ReceiptControlAuthorization<'a>>,
        }
        #[derive(Serialize)]
        struct ReceiptControlAuthorization<'a> {
            provider: &'a QualifiedRef,
            token_sha256: String,
        }
        #[derive(Serialize)]
        struct ReceiptRequest<'a> {
            schema_version: u16,
            request_id: &'a str,
            operation: CapabilityControlOperation,
            context: ReceiptContext<'a>,
            payload: &'a CapabilityDispatchTarget,
        }
        let context = &self.context.ozmad_control_authorization;
        let ozmad_control_authorization = context
            .grants
            .iter()
            .map(|grant| ReceiptControlAuthorization {
                provider: &grant.provider,
                token_sha256: {
                    let mut hasher = Sha256::new();
                    hasher.update(b"OZMA-O1-RECEIPT-CONTROL-AUTHORIZATION\0v1\0");
                    hasher.update(grant.token.as_bytes());
                    hasher
                        .finalize()
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect()
                },
            })
            .collect();
        serde_json::to_vec(&ReceiptRequest {
            schema_version: self.schema_version,
            request_id: &self.request_id,
            operation: self.operation,
            context: ReceiptContext {
                version: context.version,
                ozmad_control_authorization,
            },
            payload: &self.payload,
        })
        .map_err(|_| BrokerFault::InvalidRequest)
    }
}

/// Separate issuance intent used before the controller has an O1 bearer
/// token. It carries no identity or authority claims; the authenticated peer
/// and current dispatch are resolved by the serialized Ozmad owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct O1ControlGrantIssueRequest {
    pub schema_version: u16,
    pub request_id: String,
    pub operation: CapabilityControlOperation,
    pub dispatch_id: String,
    pub ttl_ms: u64,
}

impl O1ControlGrantIssueRequest {
    pub fn validate(&self) -> Result<(), BrokerFault> {
        if self.schema_version != O1_GRANT_ISSUE_SCHEMA_VERSION
            || !valid_request_id(&self.request_id)
            || !valid_request_id(&self.dispatch_id)
            || self.ttl_ms == 0
            || self.ttl_ms > MAX_O1_GRANT_TTL_MS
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

/// Successful issue replies contain the O1 bearer credential. Its debug form
/// is redacted and its allocation is cleared when the response is dropped.
#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct O1ControlGrantIssueResponse {
    pub schema_version: u16,
    pub request_id: String,
    pub result: Result<String, BrokerFault>,
}

impl std::fmt::Debug for O1ControlGrantIssueResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("O1ControlGrantIssueResponse")
            .field("schema_version", &self.schema_version)
            .field("request_id", &self.request_id)
            .field("result", &self.result.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl Drop for O1ControlGrantIssueResponse {
    fn drop(&mut self) {
        if let Ok(token) = &mut self.result {
            token.zeroize();
        }
    }
}

impl O1ControlGrantIssueResponse {
    pub(crate) fn take_result(&mut self) -> Result<String, BrokerFault> {
        std::mem::replace(&mut self.result, Err(BrokerFault::Unavailable))
    }

    pub fn validate_for(&self, request: &O1ControlGrantIssueRequest) -> Result<(), BrokerFault> {
        if self.schema_version != O1_GRANT_ISSUE_SCHEMA_VERSION
            || self.request_id != request.request_id
            || self
                .result
                .as_ref()
                .is_ok_and(|token| !valid_ozmad_control_authorization(token))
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

fn valid_request_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_REQUEST_ID_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn valid_ozmad_control_authorization(value: &str) -> bool {
    value.len() == 48
        && value.starts_with("ozc1_")
        && value[5..]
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

    fn preflight(&mut self, peer: AuthenticatedPeerCredentials) -> Result<(), BrokerFault>;
    fn authorize(
        &mut self,
        peer: AuthenticatedPeerCredentials,
        request: &CapabilityControlRequest,
    ) -> Result<Self::Context, BrokerFault>;

    /// Poll bounded external authority updates on the serialized runtime
    /// owner. Implementations that do not own update sources have no work.
    fn process_pending_owner_updates(&mut self) -> Result<(), BrokerFault> {
        Ok(())
    }
}

/// O1 handler kept separate from broker v1's `RequestHandler<BrokerRequest>`.
/// Effectful implementations must enforce controller scope and the trusted
/// Ozmad control authorization at the effect boundary.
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
    peer: AuthenticatedPeerCredentials,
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
        peer: AuthenticatedPeerCredentials,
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
        self.handle_next_with(timeout, authorizer, |_, context, request| {
            handler.handle(context, request)
        })
    }

    /// Handle one request with an owner callback that also receives the
    /// authorizer after authorization. This lets one serialized owner retain
    /// its dispatch controller while the callback borrows the broker's
    /// existing runtime handler and workload store. It does not add authority
    /// or change the fail-closed result when lifecycle inputs are absent.
    pub fn handle_next_with<A, F>(
        &mut self,
        timeout: Duration,
        authorizer: &mut A,
        mut handler: F,
    ) -> Result<(), RecvTimeoutError>
    where
        A: CapabilityControlAuthorizer,
        F: FnMut(&mut A, &A::Context, &CapabilityControlRequest) -> Result<StrictJson, BrokerFault>,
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
                            handler(authorizer, &context, &pending.request)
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
    serve_one_with_timeout_inner(stream, timeout, authorizer, handler, |_, _| false)
}

/// QEMU/test-only transport hook for simulating a lost O1 response after the
/// authorized handler has durably recorded its receipt. Returning `true`
/// drops the accepted stream without writing a response; the caller can then
/// retry the exact request and verify receipt replay.
#[cfg(all(feature = "qemu-smoke", any(target_os = "linux", target_os = "macos")))]
pub fn serve_one_with_timeout_and_reply_filter<A, H, F>(
    stream: &mut UnixStream,
    timeout: Duration,
    authorizer: &mut A,
    handler: &mut H,
    drop_response: F,
) -> io::Result<()>
where
    A: CapabilityControlAuthorizer,
    H: CapabilityControlHandler<A::Context>,
    F: FnMut(&CapabilityControlRequest, &Result<StrictJson, BrokerFault>) -> bool,
{
    serve_one_with_timeout_inner(stream, timeout, authorizer, handler, drop_response)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn serve_one_with_timeout_inner<A, H, F>(
    stream: &mut UnixStream,
    timeout: Duration,
    authorizer: &mut A,
    handler: &mut H,
    mut drop_response: F,
) -> io::Result<()>
where
    A: CapabilityControlAuthorizer,
    H: CapabilityControlHandler<A::Context>,
    F: FnMut(&CapabilityControlRequest, &Result<StrictJson, BrokerFault>) -> bool,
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
    let peer = broker::authenticated_peer_credentials(stream.as_raw_fd())?;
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
    if drop_response(&request, &result) {
        return Ok(());
    }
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
    let peer = broker::authenticated_peer_credentials(stream.as_raw_fd())?;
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
                ozmad_control_authorization:
                    crate::capability_control_protocol::OzmadControlAuthorizationContext::test_context(),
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

        fn preflight(&mut self, peer: AuthenticatedPeerCredentials) -> Result<(), BrokerFault> {
            if let Some(calls) = &self.preflight_calls {
                calls.set(calls.get() + 1);
            }
            if peer.credentials().uid == self.allowed_uid {
                Ok(())
            } else {
                Err(BrokerFault::Denied)
            }
        }

        fn authorize(
            &mut self,
            peer: AuthenticatedPeerCredentials,
            _: &CapabilityControlRequest,
        ) -> Result<Self::Context, BrokerFault> {
            Ok(peer.credentials())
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

    fn authenticated_peer(pid: u32, uid: u32) -> AuthenticatedPeerCredentials {
        crate::broker::test_authenticated_peer_credentials(peer(pid, uid))
    }

    fn future_deadline() -> Instant {
        Instant::now() + Duration::from_secs(1)
    }

    fn request_with_id(request_id: &str) -> CapabilityControlRequest {
        CapabilityControlRequest {
            context: crate::capability_control_protocol::CapabilityControlContext {
                ozmad_control_authorization:
                    crate::capability_control_protocol::OzmadControlAuthorizationContext::test_context(),
            },
            request_id: request_id.into(),
            ..request("dispatch-1")
        }
    }

    #[test]
    fn bounded_forwarder_preserves_peer_and_serializes_owner_effects() {
        let (sender, mut owner) = bounded_runtime_forwarder(2).unwrap();
        let first = sender
            .try_submit(
                authenticated_peer(11, 7),
                request_with_id("first"),
                future_deadline(),
            )
            .unwrap();
        let second = sender
            .try_submit(
                authenticated_peer(12, 7),
                request_with_id("second"),
                future_deadline(),
            )
            .unwrap();
        assert!(matches!(
            sender.try_submit(
                authenticated_peer(13, 7),
                request_with_id("overflow"),
                future_deadline()
            ),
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
            .try_submit(
                authenticated_peer(11, 99),
                request_with_id("denied"),
                future_deadline(),
            )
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
            sender.try_submit(
                authenticated_peer(11, 7),
                request_with_id("no-owner"),
                future_deadline()
            ),
            Err(CapabilityControlQueueError::Disconnected)
        ));
    }

    #[test]
    fn client_disconnect_does_not_cancel_an_already_queued_owner_effect() {
        let (sender, mut owner) = bounded_runtime_forwarder(1).unwrap();
        let reply = sender
            .try_submit(
                authenticated_peer(11, 7),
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
                authenticated_peer(11, 7),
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
        assert_eq!(CAPABILITY_CONTROL_SCHEMA_VERSION, 3);
        assert!(request("d1").validate().is_ok());
        let wire = serde_json::to_value(request("d1")).unwrap();
        assert!(wire["context"]["ozmad_control_authorization"].is_object());
        assert!(wire["context"]["provider_grant"].is_null());
        assert_eq!(
            wire["context"]["ozmad_control_authorization"]["grants"][0]["token"],
            format!("ozc1_{}", "A".repeat(43))
        );
        assert!(format!("{:?}", request("d1")).contains("[REDACTED]"));
        let receipt_bytes = request("d1").receipt_identity_bytes().unwrap();
        assert!(!String::from_utf8(receipt_bytes)
            .unwrap()
            .contains(&"A".repeat(43)));

        let mut invalid_grant = request("d1");
        invalid_grant.context.ozmad_control_authorization.grants[0].token =
            "signed-claims-are-not-a-grant".into();
        assert_eq!(invalid_grant.validate(), Err(BrokerFault::InvalidRequest));

        let mut a4_token_in_o1 = request("d1");
        a4_token_in_o1.context.ozmad_control_authorization.grants[0].token =
            format!("pg1_{}", "A".repeat(43));
        assert_eq!(a4_token_in_o1.validate(), Err(BrokerFault::InvalidRequest));

        let mut wrong_version = request("d1");
        wrong_version.schema_version = CAPABILITY_CONTROL_SCHEMA_VERSION + 1;
        assert_eq!(wrong_version.validate(), Err(BrokerFault::InvalidRequest));
        let mut old_version = request("d1");
        old_version.schema_version = 2;
        assert_eq!(old_version.validate(), Err(BrokerFault::InvalidRequest));

        let mut invalid_id = request("d1");
        invalid_id.request_id = "bad/id".into();
        assert_eq!(invalid_id.validate(), Err(BrokerFault::InvalidRequest));

        let oversized = request(&"x".repeat(MAX_REQUEST_ID_BYTES + 1));
        assert_eq!(oversized.validate(), Err(BrokerFault::InvalidRequest));

        let capabilities = CapabilityControlRequest {
            context: crate::capability_control_protocol::CapabilityControlContext {
                ozmad_control_authorization:
                    crate::capability_control_protocol::OzmadControlAuthorizationContext::test_context(),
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
        let grant = format!("ozc1_{}", "A".repeat(43));
        let duplicate = format!(
            r#"{{"schema_version":3,"request_id":"r1","operation":"start","context":{{"ozmad_control_authorization":{{"version":1,"grants":[{{"provider":{{"mesh":"test-mesh","id":"test-provider"}},"token":"{grant}"}}]}}}},"payload":{{"dispatch_id":"d1","dispatch_id":"d2"}}}}"#
        );
        assert!(serde_json::from_str::<CapabilityControlRequest>(&duplicate).is_err());

        let unknown = format!(
            r#"{{"schema_version":3,"request_id":"r1","operation":"start","context":{{"ozmad_control_authorization":{{"version":1,"grants":[{{"provider":{{"mesh":"test-mesh","id":"test-provider"}},"token":"{grant}"}}]}},"controller":"claimed"}},"payload":{{"dispatch_id":"d1"}}}}"#
        );
        assert!(serde_json::from_str::<CapabilityControlRequest>(&unknown).is_err());

        let claimed_readiness = format!(
            r#"{{"schema_version":3,"request_id":"r1","operation":"readiness","context":{{"ozmad_control_authorization":{{"version":1,"grants":[{{"provider":{{"mesh":"test-mesh","id":"test-provider"}},"token":"ozc1_{}"}}]}}}},"payload":{{"dispatch_id":"d1"}}}}"#,
            "A".repeat(43)
        );
        assert!(serde_json::from_str::<CapabilityControlRequest>(&claimed_readiness).is_err());

        // O1 is unpublished: the old `provider_grant` field and token domain
        // are rejected rather than treated as lifecycle authority.
        let old_profile = format!(
            r#"{{"schema_version":2,"request_id":"r1","operation":"start","context":{{"provider_grant":{{"version":1,"grants":[{{"provider":{{"mesh":"test-mesh","id":"test-provider"}},"token":"pg1_{}"}}]}}}},"payload":{{"dispatch_id":"d1"}}}}"#,
            "A".repeat(43)
        );
        assert!(serde_json::from_str::<CapabilityControlRequest>(&old_profile).is_err());
    }

    #[test]
    fn ozmad_control_authorizations_are_qualified_unique_and_selected_by_provider_identity() {
        let context = OzmadControlAuthorizationContext::test_context();
        let provider = QualifiedRef {
            mesh: "test-mesh".into(),
            id: "test-provider".into(),
        };
        assert_eq!(
            context.token_for_provider(&provider).unwrap(),
            format!("ozc1_{}", "A".repeat(43))
        );
        assert_eq!(
            context.token_for_provider(&QualifiedRef {
                mesh: "other-mesh".into(),
                id: "test-provider".into(),
            }),
            Err(BrokerFault::Denied)
        );

        let mut duplicate_provider = OzmadControlAuthorizationContext::test_context();
        duplicate_provider
            .grants
            .push(OzmadControlAuthorizationEntry {
                provider,
                token: format!("ozc1_{}", "B".repeat(43)),
            });
        assert_eq!(
            duplicate_provider.validate(),
            Err(BrokerFault::InvalidRequest)
        );

        let mut unsupported_version = OzmadControlAuthorizationContext::test_context();
        unsupported_version.version = 2;
        assert_eq!(
            unsupported_version.validate(),
            Err(BrokerFault::InvalidRequest)
        );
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

            fn preflight(&mut self, peer: AuthenticatedPeerCredentials) -> Result<(), BrokerFault> {
                if peer.credentials().uid == unsafe { libc::geteuid() } {
                    Ok(())
                } else {
                    Err(BrokerFault::Denied)
                }
            }

            fn authorize(
                &mut self,
                peer: AuthenticatedPeerCredentials,
                _: &CapabilityControlRequest,
            ) -> Result<Self::Context, BrokerFault> {
                Ok(peer.credentials().uid)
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
