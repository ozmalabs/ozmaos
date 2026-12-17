//! Local one-use launch-handle handshake for O1 worker processes.
//!
//! The client proves possession of a server-minted handle. Ozmad also obtains
//! kernel peer credentials and requires a host policy to bind both to the
//! expected worker. The resulting server-only session must stay attached to
//! the same open socket and is invalidated on fence or dispatch revocation.

use crate::broker::{self, PeerCredentials, StrictJson};
use crate::capability_dispatch::{DispatchMutationReply, ReadinessEvidence};
use crate::capability_launch::{
    CapabilityLaunchBinding, CapabilityLaunchRegistry, CapabilityWorkerPeerPolicy,
    CapabilityWorkerSession,
};
use crate::capability_worker_control::{CapabilityWorkerControl, CapabilityWorkerControlError};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::io;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::fd::AsRawFd;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::unix::net::UnixStream;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::sync::{Arc, Mutex};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const CAPABILITY_WORKER_HANDSHAKE_VERSION: u16 = 7;
/// Local owner work may include fsync-backed lease readmission and receipt
/// publication; it has its own bound after the client frame is received.
pub const CAPABILITY_WORKER_RECONNECT_OWNER_TIMEOUT: Duration = Duration::from_secs(30);
/// Acceptance delivery gets a fresh short deadline after the owner returns.
pub const CAPABILITY_WORKER_ACCEPT_RESPONSE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_HANDSHAKE_FRAME_BYTES: usize = 4096;

/// Proof produced only after the reconnect token and kernel socket peer have
/// both been checked against a trusted, pidfd-held adoption candidate.
#[derive(Debug, Clone)]
pub struct AuthenticatedWorkerReconnect {
    pub(crate) binding: CapabilityLaunchBinding,
    pub(crate) peer_pid: u32,
    pub(crate) reconnect_handle_digest: String,
}

/// Authenticate a reconnect attempt against the digest recovered from the
/// durable native-process journal. The caller must obtain `binding` and
/// `expected_digest` from a candidate already held by NativeProcessBackend.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn authenticate_reconnect(
    stream: &UnixStream,
    binding: &CapabilityLaunchBinding,
    expected_digest: &str,
    reconnect_handle: &str,
    policy: &mut (impl CapabilityWorkerPeerPolicy + ?Sized),
) -> io::Result<AuthenticatedWorkerReconnect> {
    binding
        .validate()
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "reconnect binding denied"))?;
    let peer = broker::peer_credentials(stream.as_raw_fd())?;
    if peer.pid == 0 || !policy.authorize_reconnect_peer(peer, binding) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "reconnect peer denied",
        ));
    }
    let presented = format!("{:x}", Sha256::digest(reconnect_handle.as_bytes()));
    let difference = presented.bytes().zip(expected_digest.bytes()).fold(
        presented.len() ^ expected_digest.len(),
        |difference, (a, b)| difference | usize::from(a ^ b),
    );
    if expected_digest.len() != 64 || difference != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "reconnect proof denied",
        ));
    }
    Ok(AuthenticatedWorkerReconnect {
        binding: binding.clone(),
        peer_pid: peer.pid,
        reconnect_handle_digest: expected_digest.to_ascii_lowercase(),
    })
}
const MAX_READINESS_FRAME_BYTES: usize = 4096;
const MAX_REGISTER_FRAME_BYTES: usize = 65_536;
const MAX_REGISTER_TIMEOUT_MS: u32 = 300_000;
const CAPABILITY_WIRE_PROTOCOL_VERSION: u16 = 1;

#[derive(Serialize)]
struct WorkerRegisterFrame<'a> {
    protocol_version: u16,
    request_id: &'a str,
    operation: &'static str,
    payload: WorkerRegisterPayload<'a>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(test)]
struct ReceivedWorkerRegisterFrame {
    protocol_version: u16,
    request_id: String,
    operation: String,
    payload: ReceivedWorkerRegisterPayload,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(test)]
struct ReceivedWorkerRegisterPayload {
    phase: String,
    generation: u64,
    timeout_ms: u32,
    leases: Vec<crate::capability_lease_delivery::DeliveredLease>,
}

#[derive(Serialize)]
struct WorkerRegisterPayload<'a> {
    phase: &'static str,
    generation: u64,
    timeout_ms: u32,
    leases: &'a [crate::capability_lease_delivery::DeliveredLease],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerLifecycleResponse {
    protocol_version: u16,
    request_id: String,
    result: Result<StrictJson, WorkerLifecycleFault>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum WorkerLifecycleFault {
    InvalidRequest,
    Denied,
    NotFound,
    Conflict,
    Unavailable,
    Timeout,
    Uncertain,
    ResourceExhausted,
    BackendUnavailable,
}

/// Resolve, validate and deliver one ABI 1.1 `lifecycle/register` request over
/// an authenticated worker session. The resolver must use only trusted,
/// digest-pinned manifest and provider state. Its result is never persisted.
/// The launch registry remains locked through the bounded exchange so revoke
/// cannot race between liveness validation and authority delivery.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn register_worker_leases<
    R: crate::capability_lease_delivery::CapabilityLeaseDeliveryResolver,
>(
    stream: &mut UnixStream,
    timeout: Duration,
    registry: &Arc<Mutex<CapabilityLaunchRegistry>>,
    session: &CapabilityWorkerSession,
    request_id: &str,
    register_timeout_ms: u32,
    resolver: &mut R,
) -> io::Result<()> {
    if timeout.is_zero()
        || register_timeout_ms == 0
        || register_timeout_ms > MAX_REGISTER_TIMEOUT_MS
        || !valid_worker_request_id(request_id)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid worker register request",
        ));
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "timeout is too large"))?;

    let binding = {
        let state = registry
            .lock()
            .map_err(|_| io::Error::other("worker registry lock poisoned"))?;
        require_active_worker_session(stream, &state, session)?;
        session.binding().clone()
    };
    let request = crate::capability_lease_delivery::CapabilityLeaseDeliveryRequest {
        dispatch_id: binding.dispatch_id.clone(),
        generation: binding.generation,
        request_id: request_id.to_owned(),
        manifest_digest: binding.manifest_digest.clone(),
        sdk_leases: binding.sdk_leases.clone(),
    };
    let resolved = resolver.resolve(&request).map_err(|error| {
        let kind = match error {
            crate::capability_lease_delivery::CapabilityLeaseResolverError::Denied => {
                io::ErrorKind::PermissionDenied
            }
            crate::capability_lease_delivery::CapabilityLeaseResolverError::Unavailable => {
                io::ErrorKind::WouldBlock
            }
        };
        io::Error::new(kind, "trusted worker lease resolution failed")
    })?;
    resolved
        .validate_for(&request)
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "invalid worker lease set"))?;

    let frame = WorkerRegisterFrame {
        protocol_version: CAPABILITY_WIRE_PROTOCOL_VERSION,
        request_id,
        operation: "lifecycle",
        payload: WorkerRegisterPayload {
            phase: "register",
            generation: binding.generation,
            timeout_ms: register_timeout_ms,
            leases: &resolved.delivered_leases,
        },
    };
    let mut state = registry
        .lock()
        .map_err(|_| io::Error::other("worker registry lock poisoned"))?;
    let peer = broker::peer_credentials(stream.as_raw_fd())?;
    state
        .with_active_session(session, peer, |current| {
            if current != &binding {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "worker binding changed during lease resolution",
                ));
            }
            broker::write_sensitive_json_frame_until(
                stream,
                &frame,
                deadline,
                MAX_REGISTER_FRAME_BYTES - 4,
            )?;
            let response: WorkerLifecycleResponse =
                broker::read_json_frame_until(stream, deadline, MAX_REGISTER_FRAME_BYTES - 4)?;
            if response.protocol_version != CAPABILITY_WIRE_PROTOCOL_VERSION
                || response.request_id != request_id
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "worker register response binding mismatch",
                ));
            }
            match response.result {
                Ok(_) => Ok(()),
                Err(_fault) => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "worker rejected capability registration",
                )),
            }
        })
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "worker session revoked during registration",
            )
        })?
}

fn valid_worker_request_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

/// One independently served authenticated worker channel. Implementations
/// must check `require_active_worker_session` before reads and hold the registry
/// mutex while `with_authenticated_worker_effect` commits any effect.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub trait CapabilityWorkerChannelHandler: Send + Sync + 'static {
    fn serve(
        &self,
        stream: &mut UnixStream,
        session: &CapabilityWorkerSession,
        registry: Arc<Mutex<CapabilityLaunchRegistry>>,
        shutdown: Arc<std::sync::atomic::AtomicBool>,
    );
}

/// Peer policy for the development NativeProcessBackend. It accepts only the
/// exact live direct child named by the trusted launch binding, not a sibling
/// process sharing the Supervisor's UID or a descendant that inherited data.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub struct NativeProcessWorkerPeerPolicy {
    backend: Arc<Mutex<crate::native_process::NativeProcessBackend>>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl NativeProcessWorkerPeerPolicy {
    pub fn new(backend: Arc<Mutex<crate::native_process::NativeProcessBackend>>) -> Self {
        Self { backend }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl CapabilityWorkerPeerPolicy for NativeProcessWorkerPeerPolicy {
    fn authorize_peer(&mut self, peer: PeerCredentials, binding: &CapabilityLaunchBinding) -> bool {
        let Ok(workload_id) = crate::workload::WorkloadId::parse(binding.workload_id.clone())
        else {
            return false;
        };
        let Ok(mut backend) = self.backend.lock() else {
            return false;
        };
        backend
            .is_live_direct_worker(&workload_id, peer.pid)
            .unwrap_or(false)
    }

    fn authorize_reconnect_peer(
        &mut self,
        peer: PeerCredentials,
        binding: &CapabilityLaunchBinding,
    ) -> bool {
        let Ok(workload_id) = crate::workload::WorkloadId::parse(binding.workload_id.clone())
        else {
            return false;
        };
        let Ok(mut backend) = self.backend.lock() else {
            return false;
        };
        backend
            .is_live_direct_worker(&workload_id, peer.pid)
            .unwrap_or(false)
            || backend.is_recovery_candidate_direct_worker(&workload_id, peer.pid, binding)
    }
}

/// Closes the registry session on every worker-task exit, including unwind.
#[cfg(any(test, feature = "qemu-smoke", target_os = "linux", target_os = "macos"))]
pub(crate) struct WorkerSessionGuard {
    registry: Arc<Mutex<CapabilityLaunchRegistry>>,
    session: CapabilityWorkerSession,
}

#[cfg(any(test, feature = "qemu-smoke", target_os = "linux", target_os = "macos"))]
impl WorkerSessionGuard {
    pub(crate) fn new(
        registry: Arc<Mutex<CapabilityLaunchRegistry>>,
        session: CapabilityWorkerSession,
    ) -> Self {
        Self { registry, session }
    }

    pub(crate) fn session(&self) -> &CapabilityWorkerSession {
        &self.session
    }
}

#[cfg(any(test, feature = "qemu-smoke", target_os = "linux", target_os = "macos"))]
impl Drop for WorkerSessionGuard {
    fn drop(&mut self) {
        let mut registry = self
            .registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        registry.close_session(&self.session);
    }
}

struct SecretLaunchHandle(Zeroizing<String>);

impl SecretLaunchHandle {
    fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl std::fmt::Debug for SecretLaunchHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

impl Serialize for SecretLaunchHandle {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for SecretLaunchHandle {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|value| Self(Zeroizing::new(value)))
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CapabilityWorkerHello {
    schema_version: u16,
    #[serde(default)]
    launch_handle: Option<SecretLaunchHandle>,
    #[serde(default)]
    reconnect_handle: Option<SecretLaunchHandle>,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CapabilityWorkerHelloResponse {
    pub schema_version: u16,
    pub accepted: bool,
    /// Trusted launch context returned only after peer and handle checks.
    pub binding: Option<CapabilityLaunchBinding>,
}

/// Trusted O1 owner hook for reconnecting a worker after an Ozmad restart.
/// Implementations must resolve the exact held candidate and current dispatch
/// from durable trusted state, authenticate its reconnect secret and kernel
/// peer, revalidate the current resource lease, commit the adoption receipt,
/// transfer backend ownership, and establish the revocable worker session.
/// Returning success means every stage completed for this same stream and
/// binding. No implementation is installed in the development endpoint yet.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub trait CapabilityWorkerReconnectAdoption: Send + Sync {
    fn authenticate_and_adopt(
        &self,
        stream: &mut UnixStream,
        reconnect_handle: &str,
        registry: &Arc<Mutex<CapabilityLaunchRegistry>>,
        policy: &mut dyn CapabilityWorkerPeerPolicy,
        owner_timeout: Duration,
    ) -> io::Result<CapabilityWorkerSession>;
}

/// Authenticate one already accepted worker stream. A rejected hello receives
/// only a generic denial; detailed validation errors stay server-side.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn serve_worker_hello<P: CapabilityWorkerPeerPolicy>(
    stream: &mut UnixStream,
    timeout: Duration,
    registry: &mut CapabilityLaunchRegistry,
    policy: &mut P,
) -> io::Result<CapabilityWorkerSession> {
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
    let hello: CapabilityWorkerHello =
        broker::read_sensitive_json_frame_until(stream, deadline, MAX_HANDSHAKE_FRAME_BYTES - 4)?;
    let session = if hello.schema_version == CAPABILITY_WORKER_HANDSHAKE_VERSION
        && hello.reconnect_handle.is_none()
    {
        hello
            .launch_handle
            .as_ref()
            .and_then(|handle| registry.authenticate(handle.as_str(), peer, policy).ok())
    } else {
        None
    };
    let accepted = session.is_some();
    let response = CapabilityWorkerHelloResponse {
        schema_version: CAPABILITY_WORKER_HANDSHAKE_VERSION,
        accepted,
        binding: session.as_ref().map(|session| session.binding().clone()),
    };
    let response_deadline = Instant::now()
        .checked_add(CAPABILITY_WORKER_ACCEPT_RESPONSE_TIMEOUT)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "timeout is too large"))?;
    let write_result = broker::write_json_frame_until(
        stream,
        &response,
        response_deadline,
        MAX_HANDSHAKE_FRAME_BYTES - 4,
    );
    if let Err(error) = write_result {
        if let Some(session) = session.as_ref() {
            registry.close_session(session);
        }
        return Err(error);
    }
    session.ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "worker rejected"))
}

/// Shared-registry variant used by the concurrent listener. The registry is
/// locked only to snapshot and then consume the trusted binding; peer policy
/// runs between those locks so it may inspect the workload backend without
/// creating a registry/backend lock inversion. Consumption rechecks the exact
/// binding, so a concurrent revoke or competing hello fails closed.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn serve_worker_hello_shared<P: CapabilityWorkerPeerPolicy>(
    stream: &mut UnixStream,
    timeout: Duration,
    registry: &Arc<Mutex<CapabilityLaunchRegistry>>,
    policy: &mut P,
) -> io::Result<CapabilityWorkerSession> {
    serve_worker_hello_shared_with_reconnect(stream, timeout, registry, policy, None)
}

/// Shared-registry worker handshake with an optional trusted reconnect owner.
/// Launch and reconnect credentials use separate fields and cannot be
/// confused. If the trusted reconnect owner is absent, reconnect messages are
/// denied and no backend transition occurs.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn serve_worker_hello_shared_with_reconnect<P: CapabilityWorkerPeerPolicy>(
    stream: &mut UnixStream,
    timeout: Duration,
    registry: &Arc<Mutex<CapabilityLaunchRegistry>>,
    policy: &mut P,
    reconnect_owner: Option<&dyn CapabilityWorkerReconnectAdoption>,
) -> io::Result<CapabilityWorkerSession> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "timeout is too large"))?;
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "timeout must be positive",
        ));
    }
    let hello: CapabilityWorkerHello =
        broker::read_sensitive_json_frame_until(stream, deadline, MAX_HANDSHAKE_FRAME_BYTES - 4)?;
    let peer = broker::peer_credentials(stream.as_raw_fd())?;
    let launch = hello.schema_version == CAPABILITY_WORKER_HANDSHAKE_VERSION
        && hello.reconnect_handle.is_none();
    let reconnect = hello.schema_version == CAPABILITY_WORKER_HANDSHAKE_VERSION
        && hello.launch_handle.is_none();
    let session = if launch {
        let Some(handle) = hello.launch_handle.as_ref() else {
            return reject_worker_handshake(stream, deadline);
        };
        let binding = registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .binding_for_handle(handle.as_str())
            .ok();
        binding.and_then(|binding| {
            if !policy.authorize_peer(peer, &binding) {
                return None;
            }
            registry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .consume_authenticated_handle(handle.as_str(), peer, &binding)
                .ok()
        })
    } else if reconnect {
        reconnect_owner.and_then(|owner| {
            hello.reconnect_handle.as_ref().and_then(|handle| {
                owner
                    .authenticate_and_adopt(
                        stream,
                        handle.as_str(),
                        registry,
                        policy,
                        CAPABILITY_WORKER_RECONNECT_OWNER_TIMEOUT,
                    )
                    .ok()
            })
        })
    } else {
        None
    };
    let response = CapabilityWorkerHelloResponse {
        schema_version: CAPABILITY_WORKER_HANDSHAKE_VERSION,
        accepted: session.is_some(),
        binding: session.as_ref().map(|session| session.binding().clone()),
    };
    let response_deadline = Instant::now()
        .checked_add(CAPABILITY_WORKER_ACCEPT_RESPONSE_TIMEOUT)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "timeout is too large"))?;
    if let Err(error) = broker::write_json_frame_until(
        stream,
        &response,
        response_deadline,
        MAX_HANDSHAKE_FRAME_BYTES - 4,
    ) {
        if let Some(session) = session.as_ref() {
            registry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .close_session(session);
        }
        return Err(error);
    }
    session.ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "worker rejected"))
}

fn reject_worker_handshake(
    stream: &mut UnixStream,
    _deadline: Instant,
) -> io::Result<CapabilityWorkerSession> {
    let response = CapabilityWorkerHelloResponse {
        schema_version: CAPABILITY_WORKER_HANDSHAKE_VERSION,
        accepted: false,
        binding: None,
    };
    let response_deadline = Instant::now()
        .checked_add(CAPABILITY_WORKER_ACCEPT_RESPONSE_TIMEOUT)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "timeout is too large"))?;
    broker::write_json_frame_until(
        stream,
        &response,
        response_deadline,
        MAX_HANDSHAKE_FRAME_BYTES - 4,
    )?;
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "worker rejected",
    ))
}

/// Recheck the kernel peer and volatile session registry for channel liveness.
/// Do not use this check alone to authorize an effect; use
/// `with_authenticated_worker_effect` so revocation can serialize with it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn require_active_worker_session(
    stream: &UnixStream,
    registry: &CapabilityLaunchRegistry,
    session: &CapabilityWorkerSession,
) -> io::Result<PeerCredentials> {
    let peer = broker::peer_credentials(stream.as_raw_fd())?;
    if registry.session_is_active(session, peer) {
        Ok(peer)
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "worker session is revoked or peer changed",
        ))
    }
}

/// Run one effect while the caller holds mutable access to the launch registry.
/// When the registry is behind `Mutex`, retain that lock for this callback so a
/// concurrent fence/revoke cannot race past the session check.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn with_authenticated_worker_effect<T>(
    stream: &UnixStream,
    registry: &mut CapabilityLaunchRegistry,
    session: &CapabilityWorkerSession,
    effect: impl FnOnce(&crate::capability_launch::CapabilityLaunchBinding) -> T,
) -> io::Result<T> {
    let peer = broker::peer_credentials(stream.as_raw_fd())?;
    registry
        .with_active_session(session, peer, effect)
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "worker session revoked"))
}

/// Receive one bounded readiness assertion from an authenticated worker and
/// bind it to that worker's live launch session. The session is checked both
/// before reading and after the frame arrives, so a revoke during a slow read
/// cannot authorize stale readiness. The caller must still persist the
/// evidence through the dispatch lifecycle store and supply the desired
/// revision resolved from trusted dispatch state, never from the worker frame.
/// The store rejects terminal or mismatched generations.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn receive_bound_readiness(
    stream: &mut UnixStream,
    timeout: Duration,
    registry: &Arc<Mutex<CapabilityLaunchRegistry>>,
    session: &CapabilityWorkerSession,
    expected_desired_revision: u64,
) -> io::Result<(PeerCredentials, ReadinessEvidence)> {
    let (peer, evidence, ()) = receive_bound_readiness_with(
        stream,
        timeout,
        registry,
        session,
        expected_desired_revision,
        |_, _| Ok(()),
    )?;
    Ok((peer, evidence))
}

/// Receive and handle readiness while holding the launch registry's active
/// session gate. A revoke cannot race between the final session check and the
/// caller's durable lifecycle mutation. The callback must use a request ID
/// resolved by trusted provider state and should persist the exact evidence.
/// Keep the callback bounded because revocation waits for it to finish.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn receive_bound_readiness_with<T>(
    stream: &mut UnixStream,
    timeout: Duration,
    registry: &Arc<Mutex<CapabilityLaunchRegistry>>,
    session: &CapabilityWorkerSession,
    expected_desired_revision: u64,
    persist: impl FnOnce(&CapabilityLaunchBinding, &ReadinessEvidence) -> io::Result<T>,
) -> io::Result<(PeerCredentials, ReadinessEvidence, T)> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "timeout is too large"))?;
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "timeout must be positive",
        ));
    }

    let peer = require_active_worker_session(
        stream,
        &registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        session,
    )?;
    let evidence: ReadinessEvidence =
        broker::read_json_frame_until(stream, deadline, MAX_READINESS_FRAME_BYTES - 4).map_err(
            |error| {
                if error.kind() == io::ErrorKind::WouldBlock {
                    io::Error::new(io::ErrorKind::TimedOut, "readiness frame deadline elapsed")
                } else {
                    error
                }
            },
        )?;
    let expected_binding = session.binding();
    if evidence.dispatch_id != expected_binding.dispatch_id
        || evidence.generation != expected_binding.generation
        || evidence.workload_id != expected_binding.workload_id
        || evidence.sdk_leases != expected_binding.sdk_leases
        || evidence.ozma_resource_lease_id != expected_binding.resource_lease_id
        || evidence.ozma_resource_fencing_epoch != expected_binding.resource_fencing_epoch
        || expected_desired_revision == 0
        || evidence.desired_revision != expected_desired_revision
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "readiness does not match the authenticated worker",
        ));
    }

    let persisted = with_authenticated_worker_effect(
        stream,
        &mut registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        session,
        |current| {
            if current != expected_binding {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "worker binding changed during readiness report",
                ));
            }
            persist(current, &evidence)
        },
    )??;
    Ok((peer, evidence, persisted))
}

/// Receive readiness from a live worker and durably record it in the
/// capability dispatch journal before releasing the active-session gate.
/// `request_id` and `expected_desired_revision` must come from trusted O1
/// dispatch resolution; never accept either as worker-supplied authority.
/// This is a composition primitive, not an installed O1 endpoint.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn receive_and_record_readiness(
    stream: &mut UnixStream,
    timeout: Duration,
    registry: &Arc<Mutex<CapabilityLaunchRegistry>>,
    session: &CapabilityWorkerSession,
    expected_desired_revision: u64,
    request_id: &str,
    control: &mut CapabilityWorkerControl,
) -> io::Result<(PeerCredentials, ReadinessEvidence, DispatchMutationReply)> {
    let (peer, evidence, reply) = receive_bound_readiness_with(
        stream,
        timeout,
        registry,
        session,
        expected_desired_revision,
        |_, evidence| {
            control
                .record_readiness(request_id, evidence.clone())
                .map_err(|error: CapabilityWorkerControlError| io::Error::other(error.to_string()))
        },
    )?;
    Ok((peer, evidence, reply))
}

/// Receive authenticated readiness, commit or replay its durable journal
/// receipt, then acknowledge the exact request on the worker stream. A worker
/// may resend the same readiness frame after an interrupted acknowledgement;
/// the dispatch journal's request receipt makes that retry idempotent.
/// `drop_ack` is a deterministic fault-injection hook for QEMU fixtures.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn receive_and_ack_readiness(
    stream: &mut UnixStream,
    timeout: Duration,
    context: ReadinessAcknowledgementContext<'_>,
    mut drop_ack: impl FnMut(&ReadinessAcknowledgement) -> bool,
) -> io::Result<(
    PeerCredentials,
    ReadinessEvidence,
    DispatchMutationReply,
    bool,
)> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "timeout is too large"))?;
    let mut dropped = false;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "readiness acknowledgement deadline elapsed",
            ));
        }
        let (peer, evidence, mutation) = receive_and_record_readiness(
            stream,
            remaining,
            context.registry,
            context.session,
            context.expected_desired_revision,
            context.request_id,
            context.control,
        )?;
        let acknowledgement = ReadinessAcknowledgement {
            schema_version: 1,
            request_id: context.request_id.to_owned(),
            replayed: mutation.replayed,
        };
        if drop_ack(&acknowledgement) {
            dropped = true;
            continue;
        }
        let ack_deadline = Instant::now()
            .checked_add(remaining)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "timeout is too large"))?;
        broker::write_json_frame_until(
            stream,
            &acknowledgement,
            ack_deadline,
            MAX_READINESS_FRAME_BYTES - 4,
        )?;
        return Ok((peer, evidence, mutation, dropped));
    }
}

pub struct ReadinessAcknowledgementContext<'a> {
    pub registry: &'a Arc<Mutex<CapabilityLaunchRegistry>>,
    pub session: &'a CapabilityWorkerSession,
    pub expected_desired_revision: u64,
    pub request_id: &'a str,
    pub control: &'a mut CapabilityWorkerControl,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReadinessAcknowledgement {
    pub schema_version: u16,
    pub request_id: String,
    pub replayed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability_launch::{CapabilityLaunchBinding, CapabilityLaunchRegistry};
    use crate::capability_lease_delivery::{
        CapabilityLeaseDeliveryRequest, CapabilityLeaseDeliveryResolver,
        CapabilityLeaseResolverError, DeliveredLease, LeaseKind, LeaseUse, ManifestLease,
        ResolvedCapabilityLeaseDelivery, SecretLeaseHandle,
    };
    use crate::workload::LaunchSecret;
    use serde_json::Value;
    use sha2::Digest;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    struct CurrentUidPolicy;

    impl CapabilityWorkerPeerPolicy for CurrentUidPolicy {
        fn authorize_peer(
            &mut self,
            peer: PeerCredentials,
            binding: &CapabilityLaunchBinding,
        ) -> bool {
            peer.uid == unsafe { libc::geteuid() }
                && binding.dispatch_id == "dispatch-worker"
                && binding.generation == 5
        }
    }

    #[cfg(feature = "qemu-smoke")]
    struct LocalReconnectPolicy;

    #[cfg(feature = "qemu-smoke")]
    impl CapabilityWorkerPeerPolicy for LocalReconnectPolicy {
        fn authorize_peer(
            &mut self,
            peer: PeerCredentials,
            binding: &CapabilityLaunchBinding,
        ) -> bool {
            peer.uid == unsafe { libc::geteuid() }
                && binding.dispatch_id == "dispatch-a"
                && binding.generation == 5
        }
    }

    #[cfg(feature = "qemu-smoke")]
    #[test]
    fn reconnect_proof_binds_kernel_peer_token_and_exact_launch_binding() {
        let binding = CapabilityLaunchBinding {
            dispatch_id: "dispatch-a".into(),
            generation: 5,
            workload_id: "workload-a".into(),
            manifest_digest: "a".repeat(64),
            sdk_leases: vec![crate::capability_dispatch::SdkServiceDispatchLease {
                resource_id: "grid".into(),
                lease_id: "sdk-grid".into(),
                use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                epoch: Some(1),
                scope_kind: crate::capability_dispatch::SdkLeaseScopeKind::Session,
                scope: crate::capability_dispatch::SdkLeaseScope::Qualified(
                    crate::capability_dispatch::QualifiedRef {
                        mesh: "mesh-a".into(),
                        id: "session-a".into(),
                    },
                ),
            }],
            resource_lease_id: "resource-lease-a".into(),
            resource_fencing_epoch: 15,
        };
        let token = "independent-reconnect-token";
        let digest = format!("{:x}", Sha256::digest(token.as_bytes()));
        let (server, _worker) = UnixStream::pair().unwrap();
        let proof =
            authenticate_reconnect(&server, &binding, &digest, token, &mut LocalReconnectPolicy)
                .unwrap();
        assert_eq!(proof.binding, binding);
        assert_eq!(proof.peer_pid, unsafe { libc::getpid() as u32 });
        assert_eq!(proof.reconnect_handle_digest, digest);

        assert!(authenticate_reconnect(
            &server,
            &binding,
            &digest,
            "wrong-token",
            &mut LocalReconnectPolicy,
        )
        .is_err());
        let mut wrong_binding = binding;
        wrong_binding.generation += 1;
        assert!(authenticate_reconnect(
            &server,
            &wrong_binding,
            &digest,
            token,
            &mut LocalReconnectPolicy,
        )
        .is_err());
    }

    fn read_response(stream: &mut UnixStream) -> CapabilityWorkerHelloResponse {
        let mut prefix = [0; 4];
        stream.read_exact(&mut prefix).unwrap();
        let mut body = vec![0; u32::from_be_bytes(prefix) as usize];
        stream.read_exact(&mut body).unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    fn write_hello(stream: &mut UnixStream, handle: &str) {
        let body = serde_json::to_vec(&CapabilityWorkerHello {
            schema_version: CAPABILITY_WORKER_HANDSHAKE_VERSION,
            launch_handle: Some(SecretLaunchHandle(Zeroizing::new(handle.into()))),
            reconnect_handle: None,
        })
        .unwrap();
        stream
            .write_all(&(body.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&body).unwrap();
    }

    fn write_reconnect_hello(stream: &mut UnixStream, handle: &str) {
        write_json_frame(
            stream,
            &CapabilityWorkerHello {
                schema_version: CAPABILITY_WORKER_HANDSHAKE_VERSION,
                launch_handle: None,
                reconnect_handle: Some(SecretLaunchHandle(Zeroizing::new(handle.into()))),
            },
        );
    }

    fn write_json_frame<T: Serialize>(stream: &mut UnixStream, value: &T) {
        let body = serde_json::to_vec(value).unwrap();
        stream
            .write_all(&(body.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&body).unwrap();
    }

    #[test]
    fn reconnect_socket_message_without_trusted_adoption_owner_is_denied() {
        let registry = Arc::new(Mutex::new(
            CapabilityLaunchRegistry::new("/run/ozmad/worker.sock".into()).unwrap(),
        ));
        let (mut server, mut worker) = UnixStream::pair().unwrap();
        write_reconnect_hello(&mut worker, "untrusted-reconnect-secret");
        let result = serve_worker_hello_shared_with_reconnect(
            &mut server,
            Duration::from_secs(1),
            &registry,
            &mut CurrentUidPolicy,
            None,
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        let response = read_response(&mut worker);
        assert!(!response.accepted);
        assert!(response.binding.is_none());
        assert_eq!(registry.lock().unwrap().active_sessions(), 0);
    }

    #[cfg(feature = "qemu-smoke")]
    struct FixtureReconnectAdoption {
        binding: CapabilityLaunchBinding,
        token: String,
    }

    #[cfg(feature = "qemu-smoke")]
    impl CapabilityWorkerReconnectAdoption for FixtureReconnectAdoption {
        fn authenticate_and_adopt(
            &self,
            stream: &mut UnixStream,
            reconnect_handle: &str,
            registry: &Arc<Mutex<CapabilityLaunchRegistry>>,
            _policy: &mut dyn CapabilityWorkerPeerPolicy,
            _owner_timeout: Duration,
        ) -> io::Result<CapabilityWorkerSession> {
            if reconnect_handle != self.token {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "fixture reconnect denied",
                ));
            }
            let peer = broker::peer_credentials(stream.as_raw_fd())?;
            registry
                .lock()
                .map_err(|_| io::Error::other("registry lock poisoned"))?
                .open_reconnected_session(self.binding.clone(), peer)
                .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "session denied"))
        }
    }

    #[cfg(feature = "qemu-smoke")]
    #[test]
    fn failed_reconnect_acceptance_closes_the_provisional_session() {
        let binding = CapabilityLaunchBinding {
            dispatch_id: "dispatch-a".into(),
            generation: 5,
            workload_id: "workload-a".into(),
            manifest_digest: "a".repeat(64),
            sdk_leases: vec![crate::capability_dispatch::SdkServiceDispatchLease {
                resource_id: "grid".into(),
                lease_id: "sdk-grid".into(),
                use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                epoch: Some(1),
                scope_kind: crate::capability_dispatch::SdkLeaseScopeKind::Session,
                scope: crate::capability_dispatch::SdkLeaseScope::Qualified(
                    crate::capability_dispatch::QualifiedRef {
                        mesh: "mesh-a".into(),
                        id: "session-a".into(),
                    },
                ),
            }],
            resource_lease_id: "resource-lease-a".into(),
            resource_fencing_epoch: 15,
        };
        let registry = Arc::new(Mutex::new(
            CapabilityLaunchRegistry::new("/run/ozmad/worker.sock".into()).unwrap(),
        ));
        let owner = FixtureReconnectAdoption {
            binding,
            token: "durable-reconnect-token".into(),
        };
        let (mut server, mut worker) = UnixStream::pair().unwrap();
        write_reconnect_hello(&mut worker, &owner.token);
        worker.shutdown(std::net::Shutdown::Both).unwrap();
        let result = serve_worker_hello_shared_with_reconnect(
            &mut server,
            Duration::from_secs(1),
            &registry,
            &mut LocalReconnectPolicy,
            Some(&owner),
        );
        assert!(result.is_err(), "closed peer must not receive a session");
        assert_eq!(registry.lock().unwrap().active_sessions(), 0);
    }

    fn launch_handle(secret: &LaunchSecret) -> String {
        secret
            .environment()
            .into_iter()
            .find(|(key, _)| *key == LaunchSecret::HANDLE_ENV)
            .unwrap()
            .1
            .to_owned()
    }

    struct FixtureLeaseResolver {
        wrong_digest: bool,
        calls: usize,
    }

    impl CapabilityLeaseDeliveryResolver for FixtureLeaseResolver {
        fn resolve(
            &mut self,
            request: &CapabilityLeaseDeliveryRequest,
        ) -> Result<ResolvedCapabilityLeaseDelivery, CapabilityLeaseResolverError> {
            self.calls += 1;
            let mut manifest_digest = request.manifest_digest.clone();
            if self.wrong_digest {
                manifest_digest.replace_range(0..1, "b");
            }
            Ok(ResolvedCapabilityLeaseDelivery {
                dispatch_id: request.dispatch_id.clone(),
                generation: request.generation,
                request_id: request.request_id.clone(),
                manifest_digest,
                sdk_leases: request.sdk_leases.clone(),
                manifest_leases: vec![
                    ManifestLease {
                        id: "pty".into(),
                        kind: LeaseKind::Port,
                        use_kind: LeaseUse::Exclusive,
                    },
                    ManifestLease {
                        id: "host-keys".into(),
                        kind: LeaseKind::Secret,
                        use_kind: LeaseUse::Shared,
                    },
                ],
                delivered_leases: vec![
                    DeliveredLease {
                        id: "pty".into(),
                        kind: LeaseKind::Port,
                        path: None,
                        name: None,
                        handle: None,
                        address: Some("127.0.0.1:9000".into()),
                        egress: None,
                        // SDK per-resource epoch; deliberately distinct from
                        // the binding's OS workload fencing epoch (17).
                        epoch: Some(44),
                    },
                    DeliveredLease {
                        id: "host-keys".into(),
                        kind: LeaseKind::Secret,
                        path: None,
                        name: None,
                        handle: Some(SecretLeaseHandle::from("lease-handle-secret")),
                        address: None,
                        egress: None,
                        epoch: None,
                    },
                ],
            })
        }
    }

    fn read_worker_registration(stream: &mut UnixStream) -> ReceivedWorkerRegisterFrame {
        let deadline = Instant::now() + Duration::from_secs(2);
        broker::read_sensitive_json_frame_until(stream, deadline, MAX_REGISTER_FRAME_BYTES - 4)
            .unwrap()
    }

    fn write_worker_json(stream: &mut UnixStream, value: &Value) {
        let body = serde_json::to_vec(value).unwrap();
        stream
            .write_all(&(body.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&body).unwrap();
    }

    fn registration_digest(frame: &ReceivedWorkerRegisterFrame) -> [u8; 32] {
        let body = Zeroizing::new(serde_json::to_vec(frame).unwrap());
        sha2::Sha256::digest(&body).into()
    }

    #[test]
    fn hello_binds_handle_to_peer_and_revocation_invalidates_session() {
        let binding = CapabilityLaunchBinding {
            dispatch_id: "dispatch-worker".into(),
            generation: 5,
            workload_id: "workload-worker".into(),
            manifest_digest: "a".repeat(64),
            sdk_leases: vec![
                crate::capability_dispatch::SdkServiceDispatchLease {
                    resource_id: "pty".into(),
                    lease_id: "sdk-worker".into(),
                    use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                    epoch: Some(1),
                    scope_kind: crate::capability_dispatch::SdkLeaseScopeKind::Session,
                    scope: crate::capability_dispatch::SdkLeaseScope::Qualified(
                        crate::capability_dispatch::QualifiedRef {
                            mesh: "mesh-worker".into(),
                            id: "session-worker".into(),
                        },
                    ),
                },
                crate::capability_dispatch::SdkServiceDispatchLease {
                    resource_id: "host-keys".into(),
                    lease_id: "sdk-worker-2".into(),
                    use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                    epoch: Some(1),
                    scope_kind: crate::capability_dispatch::SdkLeaseScopeKind::Principal,
                    scope: crate::capability_dispatch::SdkLeaseScope::Qualified(
                        crate::capability_dispatch::QualifiedRef {
                            mesh: "mesh-worker".into(),
                            id: "principal-worker".into(),
                        },
                    ),
                },
            ],
            resource_lease_id: "resource-worker".into(),
            resource_fencing_epoch: 17,
        };
        let mut registry = CapabilityLaunchRegistry::new("/run/ozmad/worker.sock".into()).unwrap();
        let secret = registry.mint(binding.clone()).unwrap();
        let handle = launch_handle(&secret);
        let (mut client, mut server) = UnixStream::pair().unwrap();
        write_hello(&mut client, &handle);

        let session = serve_worker_hello(
            &mut server,
            Duration::from_secs(1),
            &mut registry,
            &mut CurrentUidPolicy,
        )
        .unwrap();
        assert_eq!(
            read_response(&mut client),
            CapabilityWorkerHelloResponse {
                schema_version: CAPABILITY_WORKER_HANDSHAKE_VERSION,
                accepted: true,
                binding: Some(binding.clone()),
            }
        );
        assert_eq!(session.binding(), &binding);
        assert!(require_active_worker_session(&server, &registry, &session).is_ok());
        assert_eq!(
            with_authenticated_worker_effect(&server, &mut registry, &session, |current| {
                current.resource_fencing_epoch
            })
            .unwrap(),
            binding.resource_fencing_epoch
        );

        let (mut replay_client, mut replay_server) = UnixStream::pair().unwrap();
        write_hello(&mut replay_client, &handle);
        assert_eq!(
            serve_worker_hello(
                &mut replay_server,
                Duration::from_secs(1),
                &mut registry,
                &mut CurrentUidPolicy,
            )
            .err()
            .unwrap()
            .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            read_response(&mut replay_client),
            CapabilityWorkerHelloResponse {
                schema_version: CAPABILITY_WORKER_HANDSHAKE_VERSION,
                accepted: false,
                binding: None,
            }
        );

        assert_eq!(registry.revoke_dispatch("dispatch-worker"), Ok(1));
        assert!(require_active_worker_session(&server, &registry, &session).is_err());
        assert!(
            with_authenticated_worker_effect(&server, &mut registry, &session, |_| true).is_err()
        );
        assert_eq!(registry.active_sessions(), 0);
    }

    #[test]
    fn authenticated_register_resolves_exact_resources_and_sends_per_lease_epochs() {
        let binding = CapabilityLaunchBinding {
            dispatch_id: "dispatch-worker".into(),
            generation: 5,
            workload_id: "workload-worker".into(),
            manifest_digest: "a".repeat(64),
            sdk_leases: vec![
                crate::capability_dispatch::SdkServiceDispatchLease {
                    resource_id: "pty".into(),
                    lease_id: "sdk-worker".into(),
                    use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                    epoch: Some(44),
                    scope_kind: crate::capability_dispatch::SdkLeaseScopeKind::Session,
                    scope: crate::capability_dispatch::SdkLeaseScope::Qualified(
                        crate::capability_dispatch::QualifiedRef {
                            mesh: "mesh-worker".into(),
                            id: "session-worker".into(),
                        },
                    ),
                },
                crate::capability_dispatch::SdkServiceDispatchLease {
                    resource_id: "host-keys".into(),
                    lease_id: "sdk-worker-2".into(),
                    use_kind: crate::capability_dispatch::SdkLeaseUse::Shared,
                    epoch: None,
                    scope_kind: crate::capability_dispatch::SdkLeaseScopeKind::Principal,
                    scope: crate::capability_dispatch::SdkLeaseScope::Qualified(
                        crate::capability_dispatch::QualifiedRef {
                            mesh: "mesh-worker".into(),
                            id: "principal-worker".into(),
                        },
                    ),
                },
            ],
            resource_lease_id: "resource-worker".into(),
            resource_fencing_epoch: 17,
        };
        let registry = Arc::new(Mutex::new(
            CapabilityLaunchRegistry::new("/run/ozmad/register.sock".into()).unwrap(),
        ));
        let secret = registry.lock().unwrap().mint(binding).unwrap();
        let handle = launch_handle(&secret);
        drop(secret);
        let (mut client, mut server) = UnixStream::pair().unwrap();
        write_hello(&mut client, &handle);
        let server_registry = Arc::clone(&registry);
        let server = std::thread::spawn(move || {
            let session = serve_worker_hello(
                &mut server,
                Duration::from_secs(2),
                &mut server_registry.lock().unwrap(),
                &mut CurrentUidPolicy,
            )
            .unwrap();
            let mut resolver = FixtureLeaseResolver {
                wrong_digest: false,
                calls: 0,
            };
            register_worker_leases(
                &mut server,
                Duration::from_secs(2),
                &server_registry,
                &session,
                "register-request-5",
                5_000,
                &mut resolver,
            )
            .unwrap();
            register_worker_leases(
                &mut server,
                Duration::from_secs(2),
                &server_registry,
                &session,
                "register-request-5",
                5_000,
                &mut resolver,
            )
            .unwrap();
            assert_eq!(resolver.calls, 2);
        });

        let hello = read_response(&mut client);
        assert!(hello.accepted);
        let registration = read_worker_registration(&mut client);
        assert_eq!(
            registration.protocol_version,
            CAPABILITY_WIRE_PROTOCOL_VERSION
        );
        assert_eq!(registration.request_id, "register-request-5");
        assert_eq!(registration.operation, "lifecycle");
        assert_eq!(registration.payload.phase, "register");
        assert_eq!(registration.payload.generation, 5);
        assert_eq!(registration.payload.timeout_ms, 5_000);
        assert_eq!(registration.payload.leases.len(), 2);
        assert_eq!(registration.payload.leases[0].id, "pty");
        assert_eq!(registration.payload.leases[0].epoch, Some(44));
        assert_eq!(registration.payload.leases[1].id, "host-keys");
        assert_eq!(
            registration.payload.leases[1]
                .handle
                .as_ref()
                .unwrap()
                .as_str(),
            "lease-handle-secret"
        );
        assert_eq!(registration.payload.leases[1].epoch, None);
        write_worker_json(
            &mut client,
            &serde_json::json!({
                "protocol_version": 1,
                "request_id": "register-request-5",
                "result": {"Ok": {"registered": true}}
            }),
        );
        let replay = read_worker_registration(&mut client);
        assert_eq!(
            registration_digest(&registration),
            registration_digest(&replay)
        );
        write_worker_json(
            &mut client,
            &serde_json::json!({
                "protocol_version": 1,
                "request_id": "register-request-5",
                "result": {"Ok": {"registered": true}}
            }),
        );
        server.join().unwrap();
    }

    #[test]
    fn register_rejects_resolver_manifest_digest_mismatch_before_sending_grants() {
        let binding = CapabilityLaunchBinding {
            dispatch_id: "dispatch-worker".into(),
            generation: 5,
            workload_id: "workload-worker".into(),
            manifest_digest: "a".repeat(64),
            sdk_leases: vec![crate::capability_dispatch::SdkServiceDispatchLease {
                resource_id: "pty".into(),
                lease_id: "sdk-worker".into(),
                use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                epoch: Some(1),
                scope_kind: crate::capability_dispatch::SdkLeaseScopeKind::Session,
                scope: crate::capability_dispatch::SdkLeaseScope::Qualified(
                    crate::capability_dispatch::QualifiedRef {
                        mesh: "mesh-worker".into(),
                        id: "session-worker".into(),
                    },
                ),
            }],
            resource_lease_id: "resource-worker".into(),
            resource_fencing_epoch: 17,
        };
        let registry = Arc::new(Mutex::new(
            CapabilityLaunchRegistry::new("/run/ozmad/register-mismatch.sock".into()).unwrap(),
        ));
        let secret = registry.lock().unwrap().mint(binding).unwrap();
        let handle = launch_handle(&secret);
        drop(secret);
        let (mut client, mut server) = UnixStream::pair().unwrap();
        write_hello(&mut client, &handle);
        let server_registry = Arc::clone(&registry);
        let server = std::thread::spawn(move || {
            let session = serve_worker_hello(
                &mut server,
                Duration::from_secs(2),
                &mut server_registry.lock().unwrap(),
                &mut CurrentUidPolicy,
            )
            .unwrap();
            let mut resolver = FixtureLeaseResolver {
                wrong_digest: true,
                calls: 0,
            };
            let result = register_worker_leases(
                &mut server,
                Duration::from_secs(2),
                &server_registry,
                &session,
                "register-request-5",
                5_000,
                &mut resolver,
            );
            assert_eq!(resolver.calls, 1);
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        });
        assert!(read_response(&mut client).accepted);
        server.join().unwrap();
        let mut byte = [0; 1];
        assert_eq!(client.read(&mut byte).unwrap(), 0);
    }

    #[test]
    fn readiness_receive_is_bounded_and_matches_live_worker_binding() {
        let binding = CapabilityLaunchBinding {
            dispatch_id: "dispatch-worker".into(),
            generation: 5,
            workload_id: "workload-worker".into(),
            manifest_digest: "a".repeat(64),
            sdk_leases: vec![
                crate::capability_dispatch::SdkServiceDispatchLease {
                    resource_id: "pty".into(),
                    lease_id: "sdk-worker".into(),
                    use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                    epoch: Some(1),
                    scope_kind: crate::capability_dispatch::SdkLeaseScopeKind::Session,
                    scope: crate::capability_dispatch::SdkLeaseScope::Qualified(
                        crate::capability_dispatch::QualifiedRef {
                            mesh: "mesh-worker".into(),
                            id: "session-worker".into(),
                        },
                    ),
                },
                crate::capability_dispatch::SdkServiceDispatchLease {
                    resource_id: "host-keys".into(),
                    lease_id: "sdk-worker-2".into(),
                    use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                    epoch: Some(1),
                    scope_kind: crate::capability_dispatch::SdkLeaseScopeKind::Principal,
                    scope: crate::capability_dispatch::SdkLeaseScope::Qualified(
                        crate::capability_dispatch::QualifiedRef {
                            mesh: "mesh-worker".into(),
                            id: "principal-worker".into(),
                        },
                    ),
                },
            ],
            resource_lease_id: "resource-worker".into(),
            resource_fencing_epoch: 17,
        };
        let mut registry = CapabilityLaunchRegistry::new("/run/ozmad/worker.sock".into()).unwrap();
        let secret = registry.mint(binding.clone()).unwrap();
        let handle = launch_handle(&secret);
        let (mut client, mut server) = UnixStream::pair().unwrap();
        write_hello(&mut client, &handle);
        let session = serve_worker_hello(
            &mut server,
            Duration::from_secs(1),
            &mut registry,
            &mut CurrentUidPolicy,
        )
        .unwrap();
        assert!(read_response(&mut client).accepted);
        let registry = Arc::new(Mutex::new(registry));

        let timeout = receive_bound_readiness(
            &mut server,
            Duration::from_millis(25),
            &registry,
            &session,
            9,
        )
        .unwrap_err();
        assert_eq!(timeout.kind(), io::ErrorKind::TimedOut);

        let mut wrong = ReadinessEvidence {
            dispatch_id: "other-dispatch".into(),
            workload_id: binding.workload_id.clone(),
            desired_revision: 9,
            generation: binding.generation,
            sdk_leases: binding.sdk_leases.clone(),
            ozma_resource_lease_id: binding.resource_lease_id.clone(),
            ozma_resource_fencing_epoch: binding.resource_fencing_epoch,
            outcome: crate::capability_dispatch::ReadinessOutcome::Ready,
        };
        write_json_frame(&mut client, &wrong);
        assert_eq!(
            receive_bound_readiness(&mut server, Duration::from_secs(1), &registry, &session, 9,)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        wrong.dispatch_id = binding.dispatch_id.clone();
        wrong.desired_revision = 8;
        write_json_frame(&mut client, &wrong);
        assert_eq!(
            receive_bound_readiness(&mut server, Duration::from_secs(1), &registry, &session, 9,)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        wrong.desired_revision = 9;
        if let crate::capability_dispatch::SdkLeaseScope::Qualified(scope) =
            &mut wrong.sdk_leases[0].scope
        {
            scope.id = "other-session".into();
        }
        write_json_frame(&mut client, &wrong);
        assert_eq!(
            receive_bound_readiness(&mut server, Duration::from_secs(1), &registry, &session, 9,)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        wrong.sdk_leases = binding.sdk_leases.clone();
        wrong.sdk_leases.pop();
        write_json_frame(&mut client, &wrong);
        assert_eq!(
            receive_bound_readiness(&mut server, Duration::from_secs(1), &registry, &session, 9,)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        wrong.sdk_leases = binding.sdk_leases.clone();
        wrong.sdk_leases[0].epoch = Some(2);
        write_json_frame(&mut client, &wrong);
        assert_eq!(
            receive_bound_readiness(&mut server, Duration::from_secs(1), &registry, &session, 9,)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        wrong.sdk_leases = binding.sdk_leases.clone();
        wrong.sdk_leases[1].scope = crate::capability_dispatch::SdkLeaseScope::Qualified(
            crate::capability_dispatch::QualifiedRef {
                mesh: "mesh-other".into(),
                id: "principal-worker".into(),
            },
        );
        write_json_frame(&mut client, &wrong);
        assert_eq!(
            receive_bound_readiness(&mut server, Duration::from_secs(1), &registry, &session, 9,)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        wrong.sdk_leases = binding.sdk_leases.clone();
        write_json_frame(&mut client, &wrong);
        let callback_registry = Arc::clone(&registry);
        let (peer, evidence, persisted) = receive_bound_readiness_with(
            &mut server,
            Duration::from_secs(1),
            &registry,
            &session,
            9,
            |current, actual| {
                assert_eq!(current, &binding);
                assert_eq!(actual, &wrong);
                assert!(callback_registry.try_lock().is_err());
                Ok(actual.clone())
            },
        )
        .unwrap();
        assert_eq!(peer.uid, unsafe { libc::geteuid() });
        assert_eq!(evidence, wrong);
        assert_eq!(persisted, wrong);
    }

    #[test]
    fn bad_or_replayed_handle_is_denied_without_creating_session() {
        let mut registry = CapabilityLaunchRegistry::new("/run/ozmad/worker.sock".into()).unwrap();
        let (mut client, mut server) = UnixStream::pair().unwrap();
        write_hello(&mut client, &"00".repeat(32));
        assert_eq!(
            serve_worker_hello(
                &mut server,
                Duration::from_secs(1),
                &mut registry,
                &mut CurrentUidPolicy,
            )
            .err()
            .unwrap()
            .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            read_response(&mut client),
            CapabilityWorkerHelloResponse {
                schema_version: CAPABILITY_WORKER_HANDSHAKE_VERSION,
                accepted: false,
                binding: None,
            }
        );
        assert_eq!(registry.active_sessions(), 0);
    }
}
