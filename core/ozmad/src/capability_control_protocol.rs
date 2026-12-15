//! Separate, versioned envelope for the O1 capability worker control surface.
//!
//! This profile deliberately does not add operations to `contracts/broker`
//! protocol v1. It defines independent framing and an accepted-stream serving
//! path with injectable O1 authorizer/handler traits. It does not provide the
//! trusted controller identity binding, dispatch/grant resolution, or an
//! effectful handler; production composition remains separate work.

use crate::broker::{self, BrokerFault, PeerCredentials, StrictJson};
use serde::{Deserialize, Serialize};
use std::io;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::fd::AsRawFd;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::unix::net::UnixStream;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::time::{Duration, Instant};

pub const CAPABILITY_CONTROL_SCHEMA_VERSION: u16 = 1;
pub const MAX_CAPABILITY_CONTROL_FRAME_BYTES: usize = 64 * 1024;
const MAX_REQUEST_ID_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

/// Dispatch identifiers select trusted Ozmad state; they do not carry authority.
/// The provider must resolve the selected dispatch and all related identity,
/// leases, grants and artifact data from trusted records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityDispatchTarget {
    pub dispatch_id: String,
}

/// Request profile for the dedicated O1 endpoint. Unknown request payload
/// fields (including authority, grant, and launch-handle claims) are rejected.
/// Launch secrets and readiness evidence must use their separate authenticated
/// worker channel; a controller must not assert worker readiness.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityControlRequest {
    pub schema_version: u16,
    pub request_id: String,
    pub operation: CapabilityControlOperation,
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn request(dispatch_id: &str) -> CapabilityControlRequest {
        CapabilityControlRequest {
            schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
            request_id: "o1.start.1".into(),
            operation: CapabilityControlOperation::Start,
            payload: CapabilityDispatchTarget {
                dispatch_id: dispatch_id.into(),
            },
        }
    }

    #[test]
    fn profile_is_independently_versioned_bounded_and_rejects_bad_ids() {
        assert_eq!(CAPABILITY_CONTROL_SCHEMA_VERSION, 1);
        assert!(request("d1").validate().is_ok());

        let mut wrong_version = request("d1");
        wrong_version.schema_version = CAPABILITY_CONTROL_SCHEMA_VERSION + 1;
        assert_eq!(wrong_version.validate(), Err(BrokerFault::InvalidRequest));

        let mut invalid_id = request("d1");
        invalid_id.request_id = "bad/id".into();
        assert_eq!(invalid_id.validate(), Err(BrokerFault::InvalidRequest));

        let oversized = request(&"x".repeat(MAX_REQUEST_ID_BYTES + 1));
        assert_eq!(oversized.validate(), Err(BrokerFault::InvalidRequest));

        let capabilities = CapabilityControlRequest {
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
        let duplicate = r#"{"schema_version":1,"request_id":"r1","operation":"start","payload":{"dispatch_id":"d1","dispatch_id":"d2"}}"#;
        assert!(serde_json::from_str::<CapabilityControlRequest>(duplicate).is_err());

        let unknown = r#"{"schema_version":1,"request_id":"r1","operation":"start","payload":{"dispatch_id":"d1","authority":"claimed"}}"#;
        assert!(serde_json::from_str::<CapabilityControlRequest>(unknown).is_err());

        let claimed_readiness = r#"{"schema_version":1,"request_id":"r1","operation":"readiness","payload":{"dispatch_id":"d1"}}"#;
        assert!(serde_json::from_str::<CapabilityControlRequest>(claimed_readiness).is_err());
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
