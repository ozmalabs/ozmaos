//! Local one-use launch-handle handshake for O1 worker processes.
//!
//! The client proves possession of a server-minted handle. Ozmad also obtains
//! kernel peer credentials and requires a host policy to bind both to the
//! expected worker. The resulting server-only session must stay attached to
//! the same open socket and is invalidated on fence or dispatch revocation.

use crate::broker::{self, PeerCredentials};
use crate::capability_dispatch::{DispatchMutationReply, ReadinessEvidence};
use crate::capability_launch::{
    CapabilityLaunchBinding, CapabilityLaunchRegistry, CapabilityWorkerPeerPolicy,
    CapabilityWorkerSession,
};
use crate::capability_worker_control::{CapabilityWorkerControl, CapabilityWorkerControlError};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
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

pub const CAPABILITY_WORKER_HANDSHAKE_VERSION: u16 = 4;
const MAX_HANDSHAKE_FRAME_BYTES: usize = 4096;
const MAX_READINESS_FRAME_BYTES: usize = 4096;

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
}

/// Closes the registry session on every worker-task exit, including unwind.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) struct WorkerSessionGuard {
    registry: Arc<Mutex<CapabilityLaunchRegistry>>,
    session: CapabilityWorkerSession,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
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
    launch_handle: SecretLaunchHandle,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CapabilityWorkerHelloResponse {
    pub schema_version: u16,
    pub accepted: bool,
    /// Trusted launch context returned only after peer and handle checks.
    pub binding: Option<CapabilityLaunchBinding>,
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
    let session = if hello.schema_version == CAPABILITY_WORKER_HANDSHAKE_VERSION {
        registry
            .authenticate(hello.launch_handle.as_str(), peer, policy)
            .ok()
    } else {
        None
    };
    let accepted = session.is_some();
    let response = CapabilityWorkerHelloResponse {
        schema_version: CAPABILITY_WORKER_HANDSHAKE_VERSION,
        accepted,
        binding: session.as_ref().map(|session| session.binding().clone()),
    };
    let write_result =
        broker::write_json_frame_until(stream, &response, deadline, MAX_HANDSHAKE_FRAME_BYTES - 4);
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
    let binding = if hello.schema_version == CAPABILITY_WORKER_HANDSHAKE_VERSION {
        registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .binding_for_handle(hello.launch_handle.as_str())
            .ok()
    } else {
        None
    };
    let session = binding.and_then(|binding| {
        if !policy.authorize_peer(peer, &binding) {
            return None;
        }
        registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .consume_authenticated_handle(hello.launch_handle.as_str(), peer, &binding)
            .ok()
    });
    let response = CapabilityWorkerHelloResponse {
        schema_version: CAPABILITY_WORKER_HANDSHAKE_VERSION,
        accepted: session.is_some(),
        binding: session.as_ref().map(|session| session.binding().clone()),
    };
    if let Err(error) =
        broker::write_json_frame_until(stream, &response, deadline, MAX_HANDSHAKE_FRAME_BYTES - 4)
    {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability_launch::{CapabilityLaunchBinding, CapabilityLaunchRegistry};
    use crate::workload::LaunchSecret;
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
            launch_handle: SecretLaunchHandle(Zeroizing::new(handle.into())),
        })
        .unwrap();
        stream
            .write_all(&(body.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&body).unwrap();
    }

    fn write_json_frame<T: Serialize>(stream: &mut UnixStream, value: &T) {
        let body = serde_json::to_vec(value).unwrap();
        stream
            .write_all(&(body.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&body).unwrap();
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

    #[test]
    fn hello_binds_handle_to_peer_and_revocation_invalidates_session() {
        let binding = CapabilityLaunchBinding {
            dispatch_id: "dispatch-worker".into(),
            generation: 5,
            workload_id: "workload-worker".into(),
            sdk_leases: vec![
                crate::capability_dispatch::SdkServiceDispatchLease {
                    resource_id: "pty".into(),
                    lease_id: "sdk-worker".into(),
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
    fn readiness_receive_is_bounded_and_matches_live_worker_binding() {
        let binding = CapabilityLaunchBinding {
            dispatch_id: "dispatch-worker".into(),
            generation: 5,
            workload_id: "workload-worker".into(),
            sdk_leases: vec![
                crate::capability_dispatch::SdkServiceDispatchLease {
                    resource_id: "pty".into(),
                    lease_id: "sdk-worker".into(),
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
