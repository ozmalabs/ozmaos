//! Separate local transport for request-bound O1 control-grant issuance.
//!
//! The socket captures kernel peer credentials and forwards an intent to the
//! existing serialized owner. It does not resolve controller identity, read
//! dispatch records, mint tokens, or hold grant state itself.

use crate::broker::{self, AuthenticatedPeerCredentials, BrokerFault};
use crate::capability_control_protocol::{
    O1ControlGrantIssueRequest, O1ControlGrantIssueResponse, MAX_CAPABILITY_CONTROL_FRAME_BYTES,
};
use crate::o1_control_grants::O1ControlGrantToken;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::time::{Duration, Instant};

pub trait O1ControlGrantIssuer {
    fn issue(
        &mut self,
        peer: AuthenticatedPeerCredentials,
        request: &O1ControlGrantIssueRequest,
    ) -> Result<O1ControlGrantToken, BrokerFault>;
}

struct PendingIssue {
    peer: AuthenticatedPeerCredentials,
    request: O1ControlGrantIssueRequest,
    deadline: Instant,
    reply: SyncSender<O1ControlGrantIssueResponse>,
}

pub struct O1ControlGrantIssueSender {
    tx: SyncSender<PendingIssue>,
}

pub struct O1ControlGrantIssueOwner {
    rx: Receiver<PendingIssue>,
}

pub struct O1ControlGrantIssueReply {
    rx: Receiver<O1ControlGrantIssueResponse>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum O1ControlGrantIssueQueueError {
    InvalidRequest,
    Expired,
    Full,
    Disconnected,
}

impl std::fmt::Display for O1ControlGrantIssueQueueError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidRequest => "invalid O1 grant issue request",
            Self::Expired => "O1 grant issue deadline expired",
            Self::Full => "O1 grant issue queue is full",
            Self::Disconnected => "O1 grant issue owner is unavailable",
        })
    }
}

impl std::error::Error for O1ControlGrantIssueQueueError {}

pub fn bounded_o1_grant_issue_forwarder(
    capacity: usize,
) -> Result<(O1ControlGrantIssueSender, O1ControlGrantIssueOwner), O1ControlGrantIssueQueueError> {
    if capacity == 0 {
        return Err(O1ControlGrantIssueQueueError::InvalidRequest);
    }
    let (tx, rx) = mpsc::sync_channel(capacity);
    Ok((
        O1ControlGrantIssueSender { tx },
        O1ControlGrantIssueOwner { rx },
    ))
}

impl O1ControlGrantIssueSender {
    pub fn try_submit(
        &self,
        peer: AuthenticatedPeerCredentials,
        request: O1ControlGrantIssueRequest,
        deadline: Instant,
    ) -> Result<O1ControlGrantIssueReply, O1ControlGrantIssueQueueError> {
        request
            .validate()
            .map_err(|_| O1ControlGrantIssueQueueError::InvalidRequest)?;
        if Instant::now() >= deadline {
            return Err(O1ControlGrantIssueQueueError::Expired);
        }
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .try_send(PendingIssue {
                peer,
                request,
                deadline,
                reply,
            })
            .map_err(|error| match error {
                TrySendError::Full(_) => O1ControlGrantIssueQueueError::Full,
                TrySendError::Disconnected(_) => O1ControlGrantIssueQueueError::Disconnected,
            })?;
        Ok(O1ControlGrantIssueReply { rx })
    }
}

impl O1ControlGrantIssueReply {
    pub fn recv_timeout(
        &self,
        timeout: Duration,
    ) -> Result<O1ControlGrantIssueResponse, RecvTimeoutError> {
        self.rx.recv_timeout(timeout)
    }
}

impl O1ControlGrantIssueOwner {
    /// Process one issue intent on the existing serialized O1 owner thread.
    /// A durable token is created only after the issuer rechecks membership,
    /// peer policy, dispatch state, and recovery conditions.
    pub fn handle_next<I: O1ControlGrantIssuer>(
        &mut self,
        timeout: Duration,
        issuer: &mut I,
    ) -> Result<(), RecvTimeoutError> {
        let pending = self.rx.recv_timeout(timeout)?;
        let result = if Instant::now() >= pending.deadline {
            Err(BrokerFault::Unavailable)
        } else {
            match pending.request.validate() {
                Ok(()) => match issuer.issue(pending.peer, &pending.request) {
                    Ok(token) => Ok(token.expose_for_delivery().to_owned()),
                    Err(fault) => Err(fault),
                },
                Err(fault) => Err(fault),
            }
        };
        let response = O1ControlGrantIssueResponse {
            schema_version: crate::capability_control_protocol::O1_GRANT_ISSUE_SCHEMA_VERSION,
            request_id: pending.request.request_id,
            result,
        };
        let _ = pending.reply.send(response);
        Ok(())
    }
}

/// Forward one request from an accepted local Unix stream to the single O1
/// owner. The response is exact and request-ID-bound; if it is lost after the
/// owner commits, retrying the same body recovers the same durable token.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn serve_one_forwarded_with_timeout(
    stream: &mut UnixStream,
    timeout: Duration,
    sender: &O1ControlGrantIssueSender,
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
    let request: O1ControlGrantIssueRequest =
        broker::read_json_frame_until(stream, deadline, MAX_CAPABILITY_CONTROL_FRAME_BYTES - 4)?;
    request.validate().map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "invalid O1 grant issue request")
    })?;
    let request_id = request.request_id.clone();
    let result = match sender.try_submit(peer, request.clone(), deadline) {
        Ok(reply) => {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match reply.recv_timeout(remaining) {
                Ok(mut response) => {
                    response.validate_for(&request).map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid O1 grant issue response",
                        )
                    })?;
                    response.take_result()
                }
                Err(RecvTimeoutError::Timeout) => Err(BrokerFault::Unavailable),
                Err(RecvTimeoutError::Disconnected) => Err(BrokerFault::BackendUnavailable),
            }
        }
        Err(O1ControlGrantIssueQueueError::Full | O1ControlGrantIssueQueueError::Expired) => {
            Err(BrokerFault::Unavailable)
        }
        Err(O1ControlGrantIssueQueueError::InvalidRequest) => Err(BrokerFault::InvalidRequest),
        Err(O1ControlGrantIssueQueueError::Disconnected) => Err(BrokerFault::BackendUnavailable),
    };
    let response = O1ControlGrantIssueResponse {
        schema_version: crate::capability_control_protocol::O1_GRANT_ISSUE_SCHEMA_VERSION,
        request_id,
        result,
    };
    response.validate_for(&request).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid O1 grant issue response",
        )
    })?;
    broker::write_sensitive_json_frame_until(
        stream,
        &response,
        deadline,
        MAX_CAPABILITY_CONTROL_FRAME_BYTES - 4,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> AuthenticatedPeerCredentials {
        broker::test_authenticated_peer_credentials(broker::PeerCredentials {
            pid: 123,
            uid: 456,
            gid: 789,
        })
    }

    fn request(request_id: &str) -> O1ControlGrantIssueRequest {
        O1ControlGrantIssueRequest {
            schema_version: crate::capability_control_protocol::O1_GRANT_ISSUE_SCHEMA_VERSION,
            request_id: request_id.into(),
            operation: crate::capability_control_protocol::CapabilityControlOperation::Start,
            dispatch_id: "dispatch-1".into(),
            ttl_ms: 1000,
        }
    }

    struct MustNotIssue;

    impl O1ControlGrantIssuer for MustNotIssue {
        fn issue(
            &mut self,
            _: AuthenticatedPeerCredentials,
            _: &O1ControlGrantIssueRequest,
        ) -> Result<O1ControlGrantToken, BrokerFault> {
            panic!("expired issue request reached the grant issuer")
        }
    }

    struct FixedIssuer(String);

    impl O1ControlGrantIssuer for FixedIssuer {
        fn issue(
            &mut self,
            _: AuthenticatedPeerCredentials,
            _: &O1ControlGrantIssueRequest,
        ) -> Result<O1ControlGrantToken, BrokerFault> {
            Ok(O1ControlGrantToken::test_token(self.0.clone()))
        }
    }

    #[test]
    fn issue_request_rejects_unknown_version_and_unbounded_ttl() {
        let mut malformed = request("issue-1");
        malformed.schema_version += 1;
        assert_eq!(malformed.validate(), Err(BrokerFault::InvalidRequest));

        let mut malformed = request("issue-2");
        malformed.ttl_ms = 30_001;
        assert_eq!(malformed.validate(), Err(BrokerFault::InvalidRequest));
    }

    #[test]
    fn expired_issue_is_answered_without_calling_issuer() {
        let (sender, mut owner) = bounded_o1_grant_issue_forwarder(1).unwrap();
        let reply = sender
            .try_submit(peer(), request("issue-expired"), Instant::now())
            .err()
            .expect("expired request must be rejected");
        assert_eq!(reply, O1ControlGrantIssueQueueError::Expired);

        let reply = sender
            .try_submit(
                peer(),
                request("issue-at-deadline"),
                Instant::now() + Duration::from_millis(1),
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(2));
        owner
            .handle_next(Duration::ZERO, &mut MustNotIssue)
            .unwrap();
        assert_eq!(
            reply
                .recv_timeout(Duration::from_millis(10))
                .unwrap()
                .result,
            Err(BrokerFault::Unavailable)
        );
    }

    #[test]
    fn bounded_issue_queue_rejects_overload() {
        let (sender, _owner) = bounded_o1_grant_issue_forwarder(1).unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        let _first = sender
            .try_submit(peer(), request("issue-first"), deadline)
            .unwrap();
        assert_eq!(
            sender
                .try_submit(peer(), request("issue-second"), deadline)
                .err()
                .expect("full queue must reject the second request"),
            O1ControlGrantIssueQueueError::Full
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn framed_forwarder_delivers_token_and_redacts_debug_output() {
        let (sender, mut owner) = bounded_o1_grant_issue_forwarder(1).unwrap();
        let token = format!("ozc1_{}", "A".repeat(43));
        let request = request("issue-deliver");
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let sender_thread = sender;
        let server_thread = std::thread::spawn(move || {
            serve_one_forwarded_with_timeout(&mut server, Duration::from_secs(1), &sender_thread)
                .unwrap();
        });
        let deadline = Instant::now() + Duration::from_secs(1);
        broker::write_json_frame_until(
            &mut client,
            &request,
            deadline,
            MAX_CAPABILITY_CONTROL_FRAME_BYTES - 4,
        )
        .unwrap();
        owner
            .handle_next(Duration::from_secs(1), &mut FixedIssuer(token.clone()))
            .unwrap();
        let response: O1ControlGrantIssueResponse = broker::read_json_frame_until(
            &mut client,
            Instant::now() + Duration::from_secs(1),
            MAX_CAPABILITY_CONTROL_FRAME_BYTES - 4,
        )
        .unwrap();
        assert_eq!(response.result, Ok(token.clone()));
        assert!(!format!("{response:?}").contains(&token));
        server_thread.join().unwrap();
    }
}
