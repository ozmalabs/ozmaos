//! Bounded local broker framing and Linux peer-credential boundary.
//!
//! This is transport scaffolding only. It does not create a socket, map Unix
//! accounts to app identities, or authorize any operation by itself. Callers
//! must provide an authorizer that binds peer credentials to current policy
//! before a handler can observe a request.

use serde::{de, Deserialize, Deserializer, Serialize};
use serde_json::{Map, Number, Value};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::unix::net::UnixStream;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_FRAME_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Health,
    StatusRead,
    MappingBootstrap,
    WorkloadSubmit,
    WorkloadGet,
    WorkloadStop,
    MeshWorkloadSubmit,
    MeshWorkloadGet,
    MeshWorkloadStop,
    SettingsGet,
    SettingsPut,
    GenerationManagementReconcile,
    GenerationManagementInspect,
    GenerationManagementCancel,
    GenerationManagementRelease,
    OzmaFsGet,
    OzmaFsPut,
    OzmaFsOpen,
    OzmaFsRead,
    OzmaFsRenew,
    OzmaFsRelease,
    OzmaFsSnapshot,
    OzmaFsCommittedFeed,
    OzmaFsIndexQuery,
    OzmaFsObserve,
    OzmaFsWarm,
    OzmaFsResidencyRead,
    OzmaFsResidencyRelease,
    OzmaFsResidencyRenew,
    OzmaFsHttpOpen,
    OzmaFsHttpSearch,
    OzmaFsEntryLookup,
    OzmaFsEntryFeed,
    OzmaLogAppend,
    OzmaLogTail,
    OzmaLogExport,
    OzmaFsSessionOpen,
    OzmaFsSessionJoin,
    OzmaFsSessionPropose,
    OzmaFsSessionObserve,
    OzmaFsSessionObservePayloads,
    OzmaFsSessionRevoke,
    OzmaFsSessionClose,
}

/// JSON payload that rejects duplicate object keys at every depth. Request
/// handlers still validate operation-specific shape and size constraints.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(transparent)]
pub struct StrictJson(pub Value);

impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StrictJsonVisitor;

        impl<'de> de::Visitor<'de> for StrictJsonVisitor {
            type Value = StrictJson;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("JSON without duplicate object keys")
            }

            fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
                Ok(StrictJson(Value::Bool(value)))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
                Ok(StrictJson(Value::Number(Number::from(value))))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(StrictJson(Value::Number(Number::from(value))))
            }

            fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Number::from_f64(value)
                    .map(Value::Number)
                    .map(StrictJson)
                    .ok_or_else(|| E::custom("invalid JSON number"))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(StrictJson(Value::String(value.to_owned())))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
                Ok(StrictJson(Value::String(value)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJson(Value::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJson(Value::Null))
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: de::SeqAccess<'de>,
            {
                let mut values = Vec::new();
                while let Some(value) = sequence.next_element::<StrictJson>()? {
                    values.push(value.0);
                }
                Ok(StrictJson(Value::Array(values)))
            }

            fn visit_map<A>(self, mut object: A) -> Result<Self::Value, A::Error>
            where
                A: de::MapAccess<'de>,
            {
                let mut values = Map::new();
                while let Some((key, value)) = object.next_entry::<String, StrictJson>()? {
                    if values.contains_key(&key) {
                        return Err(de::Error::custom("duplicate JSON object key"));
                    }
                    values.insert(key, value.0);
                }
                Ok(StrictJson(Value::Object(values)))
            }
        }

        deserializer.deserialize_any(StrictJsonVisitor)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerRequest {
    pub protocol_version: u16,
    pub request_id: String,
    pub operation: Operation,
    pub payload: StrictJson,
}

impl BrokerRequest {
    pub fn validate(&self) -> Result<(), BrokerFault> {
        if self.protocol_version != PROTOCOL_VERSION
            || self.request_id.is_empty()
            || self.request_id.len() > 128
            || !self
                .request_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        {
            return Err(BrokerFault::InvalidRequest);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrokerFault {
    InvalidRequest,
    Denied,
    Unsupported,
    Conflict,
    NotFound,
    ResourceExhausted,
    Unavailable,
    BackendUnavailable,
    Uncertain,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BrokerResponse {
    protocol_version: u16,
    request_id: String,
    result: Result<Value, BrokerFault>,
}

/// Authority supplied by a policy component after examining the kernel peer
/// credentials and request. Keep app/session identity out of request payloads.
pub trait RequestAuthorizer {
    type Context;

    /// Check whether this kernel peer is eligible to use the broker before
    /// reading a request frame. Implementations with peer-bound sessions
    /// should reject unknown UID/PID bindings here. This does not authorize an
    /// operation; `authorize` must still check the request after parsing it.
    fn preflight(&mut self, _peer: PeerCredentials) -> Result<(), BrokerFault> {
        Ok(())
    }

    fn authorize(
        &mut self,
        peer: PeerCredentials,
        request: &BrokerRequest,
    ) -> Result<Self::Context, BrokerFault>;
}

pub trait RequestHandler<C> {
    fn handle(&mut self, context: &C, request: &BrokerRequest) -> Result<Value, BrokerFault>;
}

/// Serve one request on an already accepted Linux Unix-domain stream.
///
/// Socket creation, filesystem permissions, client deadlines, concurrency
/// bounds and the mapping from peer credentials to app/session authority are
/// the listener owner's responsibility. This function guarantees that the
/// handler is never called before the authorizer accepts the request.
#[cfg(target_os = "linux")]
pub fn serve_one<S, A, H>(stream: &mut S, authorizer: &mut A, handler: &mut H) -> io::Result<()>
where
    S: Read + Write + AsRawFd,
    A: RequestAuthorizer,
    H: RequestHandler<A::Context>,
{
    let peer = peer_credentials(stream.as_raw_fd())?;
    authorizer
        .preflight(peer)
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "broker peer rejected"))?;
    let request = read_request(stream)?;
    let request_id = request.request_id.clone();
    let result = match request.validate() {
        Ok(()) => match authorizer.authorize(peer, &request) {
            Ok(context) => handler.handle(&context, &request),
            Err(fault) => Err(fault),
        },
        Err(fault) => Err(fault),
    };
    write_response(
        stream,
        &BrokerResponse {
            protocol_version: PROTOCOL_VERSION,
            request_id,
            result,
        },
    )
}

/// Serve one request with an absolute receive/send I/O budget. Unlike socket
/// inactivity timeouts, this deadline is not extended by a peer that drips a
/// byte just before each timeout. Time spent in the authorization and handler
/// callbacks is bounded by those callbacks and is not included in this I/O
/// deadline.
#[cfg(target_os = "linux")]
pub fn serve_one_with_timeout<A, H>(
    stream: &mut UnixStream,
    timeout: Duration,
    authorizer: &mut A,
    handler: &mut H,
) -> io::Result<()>
where
    A: RequestAuthorizer,
    H: RequestHandler<A::Context>,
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
    let peer = peer_credentials(stream.as_raw_fd())?;
    authorizer
        .preflight(peer)
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "broker peer rejected"))?;
    let request = read_request_until(stream, deadline)?;
    let request_id = request.request_id.clone();
    let result = match request.validate() {
        Ok(()) => match authorizer.authorize(peer, &request) {
            Ok(context) => handler.handle(&context, &request),
            Err(fault) => Err(fault),
        },
        Err(fault) => Err(fault),
    };
    write_response_until(
        stream,
        &BrokerResponse {
            protocol_version: PROTOCOL_VERSION,
            request_id,
            result,
        },
        deadline,
    )
}

#[cfg(target_os = "linux")]
fn peer_credentials(fd: std::os::fd::RawFd) -> io::Result<PeerCredentials> {
    let mut credentials = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `credentials` is writable for the supplied length and `fd` is
    // borrowed from the accepted Unix stream for the duration of this call.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if length as usize != std::mem::size_of::<libc::ucred>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected SO_PEERCRED size",
        ));
    }
    // SAFETY: getsockopt succeeded and returned the exact `ucred` size.
    let credentials = unsafe { credentials.assume_init() };
    if credentials.pid <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid peer pid",
        ));
    }
    Ok(PeerCredentials {
        pid: credentials.pid as u32,
        uid: credentials.uid,
        gid: credentials.gid,
    })
}

fn read_request(stream: &mut impl Read) -> io::Result<BrokerRequest> {
    let mut prefix = [0_u8; 4];
    stream.read_exact(&mut prefix)?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length == 0 || length > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "broker frame size is outside limits",
        ));
    }
    let mut frame = vec![0; length];
    stream.read_exact(&mut frame)?;
    serde_json::from_slice(&frame)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid broker request"))
}

#[cfg(target_os = "linux")]
fn read_request_until(stream: &mut UnixStream, deadline: Instant) -> io::Result<BrokerRequest> {
    let mut prefix = [0_u8; 4];
    read_exact_until(stream, &mut prefix, deadline)?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length == 0 || length > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "broker frame size is outside limits",
        ));
    }
    let mut frame = vec![0; length];
    read_exact_until(stream, &mut frame, deadline)?;
    serde_json::from_slice(&frame)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid broker request"))
}

#[cfg(target_os = "linux")]
fn read_exact_until(
    stream: &mut UnixStream,
    bytes: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    let mut offset = 0;
    while offset < bytes.len() {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        match stream.read(&mut bytes[offset..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => offset += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn write_response_until(
    stream: &mut UnixStream,
    response: &BrokerResponse,
    deadline: Instant,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(response)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid broker response"))?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "broker response exceeds frame limit",
        ));
    }
    let length = u32::try_from(bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "response too large"))?;
    write_all_until(stream, &length.to_be_bytes(), deadline)?;
    write_all_until(stream, &bytes, deadline)?;
    stream.flush()
}

#[cfg(target_os = "linux")]
fn write_all_until(stream: &mut UnixStream, bytes: &[u8], deadline: Instant) -> io::Result<()> {
    let mut offset = 0;
    while offset < bytes.len() {
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        match stream.write(&bytes[offset..]) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => offset += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn remaining(deadline: Instant) -> io::Result<Duration> {
    let duration = deadline.saturating_duration_since(Instant::now());
    if duration.is_zero() {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "broker request deadline exceeded",
        ))
    } else {
        Ok(duration)
    }
}

fn write_response(stream: &mut impl Write, response: &BrokerResponse) -> io::Result<()> {
    let bytes = serde_json::to_vec(response)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid broker response"))?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "broker response exceeds frame limit",
        ));
    }
    let length = u32::try_from(bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "response too large"))?;
    stream.write_all(&length.to_be_bytes())?;
    stream.write_all(&bytes)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::io::Cursor;

    #[test]
    fn request_ids_and_protocol_versions_are_validated() {
        let mut request = BrokerRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: "req-1".into(),
            operation: Operation::Health,
            payload: StrictJson(Value::Null),
        };
        assert_eq!(request.validate(), Ok(()));
        request.request_id = "../bad".into();
        assert_eq!(request.validate(), Err(BrokerFault::InvalidRequest));
        request.request_id = "req-1".into();
        request.protocol_version += 1;
        assert_eq!(request.validate(), Err(BrokerFault::InvalidRequest));
    }

    #[test]
    fn rejects_oversized_frames_before_allocating_the_body() {
        let mut bytes = Cursor::new(((MAX_FRAME_BYTES + 1) as u32).to_be_bytes());
        assert_eq!(
            read_request(&mut bytes).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn request_deserialization_rejects_unknown_top_level_fields() {
        let encoded = br#"{"protocol_version":1,"request_id":"r1","operation":"health","payload":null,"admin":true}"#;
        assert!(serde_json::from_slice::<BrokerRequest>(encoded).is_err());
    }

    #[test]
    fn request_deserialization_rejects_duplicate_payload_keys_recursively() {
        let encoded = br#"{"protocol_version":1,"request_id":"r1","operation":"health","payload":{"nested":{"mode":"a","mode":"b"}}}"#;
        assert!(serde_json::from_slice::<BrokerRequest>(encoded).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn handler_is_not_called_when_peer_is_denied() {
        use std::os::unix::net::UnixStream;

        struct Deny;
        impl RequestAuthorizer for Deny {
            type Context = ();
            fn authorize(
                &mut self,
                _: PeerCredentials,
                _: &BrokerRequest,
            ) -> Result<Self::Context, BrokerFault> {
                Err(BrokerFault::Denied)
            }
        }
        struct MustNotRun;
        impl RequestHandler<()> for MustNotRun {
            fn handle(&mut self, _: &(), _: &BrokerRequest) -> Result<Value, BrokerFault> {
                panic!("denied request reached handler")
            }
        }

        let (mut server, mut client) = UnixStream::pair().unwrap();
        let request = BrokerRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: "denied-1".into(),
            operation: Operation::SettingsPut,
            payload: StrictJson(json!({"key": "theme", "value": true})),
        };
        let body = serde_json::to_vec(&request).unwrap();
        client
            .write_all(&(body.len() as u32).to_be_bytes())
            .unwrap();
        client.write_all(&body).unwrap();

        serve_one(&mut server, &mut Deny, &mut MustNotRun).unwrap();

        let mut prefix = [0; 4];
        client.read_exact(&mut prefix).unwrap();
        let mut response = vec![0; u32::from_be_bytes(prefix) as usize];
        client.read_exact(&mut response).unwrap();
        let response: BrokerResponse = serde_json::from_slice(&response).unwrap();
        assert_eq!(response.result, Err(BrokerFault::Denied));
        assert_eq!(response.request_id, "denied-1");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn preflight_rejects_peer_before_waiting_for_request_frame() {
        use std::cell::Cell;
        use std::os::unix::net::UnixStream;
        use std::time::Instant;

        struct PreflightDeny(Cell<Option<PeerCredentials>>);
        impl RequestAuthorizer for PreflightDeny {
            type Context = ();

            fn preflight(&mut self, peer: PeerCredentials) -> Result<(), BrokerFault> {
                self.0.set(Some(peer));
                Err(BrokerFault::Denied)
            }

            fn authorize(
                &mut self,
                _: PeerCredentials,
                _: &BrokerRequest,
            ) -> Result<Self::Context, BrokerFault> {
                panic!("request authorization ran after preflight denial")
            }
        }
        struct Unused;
        impl RequestHandler<()> for Unused {
            fn handle(&mut self, _: &(), _: &BrokerRequest) -> Result<Value, BrokerFault> {
                panic!("denied peer reached request handler")
            }
        }

        let (mut server, _client) = UnixStream::pair().unwrap();
        let mut authorizer = PreflightDeny(Cell::new(None));
        let started = Instant::now();
        let error = serve_one_with_timeout(
            &mut server,
            Duration::from_secs(2),
            &mut authorizer,
            &mut Unused,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(started.elapsed() < Duration::from_millis(500));
        let peer = authorizer.0.get().expect("preflight sees SO_PEERCRED");
        assert_eq!(peer.pid, std::process::id());
        assert_eq!(peer.uid, unsafe { libc::geteuid() });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn authorizer_receives_kernel_peer_credentials_before_dispatch() {
        use std::os::unix::net::UnixStream;

        struct Allow;
        impl RequestAuthorizer for Allow {
            type Context = PeerCredentials;
            fn authorize(
                &mut self,
                peer: PeerCredentials,
                _: &BrokerRequest,
            ) -> Result<Self::Context, BrokerFault> {
                Ok(peer)
            }
        }
        struct Echo;
        impl RequestHandler<PeerCredentials> for Echo {
            fn handle(
                &mut self,
                peer: &PeerCredentials,
                _: &BrokerRequest,
            ) -> Result<Value, BrokerFault> {
                Ok(json!({"pid": peer.pid, "uid": peer.uid, "gid": peer.gid}))
            }
        }

        let (mut server, mut client) = UnixStream::pair().unwrap();
        let request = BrokerRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: "allowed-1".into(),
            operation: Operation::Health,
            payload: StrictJson(Value::Null),
        };
        let body = serde_json::to_vec(&request).unwrap();
        client
            .write_all(&(body.len() as u32).to_be_bytes())
            .unwrap();
        client.write_all(&body).unwrap();

        serve_one(&mut server, &mut Allow, &mut Echo).unwrap();

        let mut prefix = [0; 4];
        client.read_exact(&mut prefix).unwrap();
        let mut response = vec![0; u32::from_be_bytes(prefix) as usize];
        client.read_exact(&mut response).unwrap();
        let response: BrokerResponse = serde_json::from_slice(&response).unwrap();
        let result = response.result.unwrap();
        assert_eq!(result["pid"], std::process::id());
        assert_eq!(result["uid"], unsafe { libc::geteuid() });
        assert_eq!(result["gid"], unsafe { libc::getegid() });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn absolute_deadline_stops_slowloris_byte_drips() {
        use std::os::unix::net::UnixStream;
        use std::thread;
        use std::time::Instant;

        struct Deny;
        impl RequestAuthorizer for Deny {
            type Context = ();
            fn authorize(
                &mut self,
                _: PeerCredentials,
                _: &BrokerRequest,
            ) -> Result<Self::Context, BrokerFault> {
                Err(BrokerFault::Denied)
            }
        }
        struct Unused;
        impl RequestHandler<()> for Unused {
            fn handle(&mut self, _: &(), _: &BrokerRequest) -> Result<Value, BrokerFault> {
                panic!("incomplete request reached handler")
            }
        }

        let (mut server, mut client) = UnixStream::pair().unwrap();
        let writer = thread::spawn(move || {
            for _ in 0..8 {
                if client.write_all(&[0]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(30));
            }
        });
        let started = Instant::now();
        let error = serve_one_with_timeout(
            &mut server,
            Duration::from_millis(80),
            &mut Deny,
            &mut Unused,
        )
        .unwrap_err();
        assert!(matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        assert!(started.elapsed() < Duration::from_millis(500));
        drop(server);
        writer.join().unwrap();
    }
}
