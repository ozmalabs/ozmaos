//! Runtime lease boundary for authenticated kernel QUIC status connections.
//!
//! This is an adapter interface, not an active transport. A future trusted
//! connector must call the patched libquic certificate handshake, validate
//! current revocation policy, and pass its evidence here while it still owns
//! the connected socket. Broker requests cannot construct this lease. Until a
//! connector is composed into runtime policy, `KernelQuicLeaseSource` must
//! return `None` and forced status reads remain unavailable.

use crate::app_session::AppSessionContext;
use crate::broker::BrokerFault;
use crate::forced_kernel_status::StatusBinding;
use std::os::fd::{AsRawFd, RawFd};

const REQUIRED_TLS_VERSION: &str = "TLS1.3";
const REQUIRED_ALPN: &str = "ozma-status/1";
const MAX_REVOCATION_AGE_MS: u64 = 5_000;
const MAX_LEASE_LIFETIME_MS: u64 = 1_000;

/// Evidence returned by `quic_client_authenticated_handshake` after its
/// system-chain, hostname, TLS 1.3, ALPN and SPKI pin checks have succeeded.
/// Its fields remain crate-private so a broker request or external caller
/// cannot manufacture a successful proof.
#[derive(Clone, Debug)]
pub(crate) struct AuthenticatedHandshakeEvidence {
    peer_spki_sha256: [u8; 32],
    tls_exporter: [u8; 32],
    tls_version: String,
    alpn: String,
    server_name: String,
}

/// Trusted connector boundary. Implementations must invoke the patched libquic
/// handshake with the supplied descriptor itself, then validate revocation
/// against the returned peer evidence and current root-owned policy. This trait
/// is crate-private: app-facing callers cannot supply handshake evidence.
pub(crate) trait AuthenticatedKernelQuicConnector {
    fn authenticate_socket(
        &mut self,
        socket_fd: RawFd,
        binding: &StatusBinding,
    ) -> Result<AuthenticatedHandshakeEvidence, BrokerFault>;

    fn check_revocation(
        &mut self,
        evidence: &AuthenticatedHandshakeEvidence,
        binding: &StatusBinding,
        now_ms: u64,
    ) -> Result<u64, BrokerFault>;
}

/// A short-lived, app-session-scoped claim about one already authenticated
/// kernel QUIC socket. The socket cookie prevents a lease from being replayed
/// against another descriptor, even if the numeric file descriptor is reused.
#[derive(Clone, Debug)]
pub struct KernelQuicConnectionLease {
    socket_cookie: u64,
    attachment_id: String,
    service_id: String,
    caller_id: String,
    owner_id: String,
    artifact_sha256: Option<String>,
    profile: String,
    mapping_digest: String,
    tls_version: String,
    server_name: String,
    alpn: String,
    peer_spki_sha256: [u8; 32],
    tls_exporter: [u8; 32],
    revocation_checked_at_ms: u64,
    expires_at_ms: u64,
}

impl KernelQuicConnectionLease {
    /// Acquire authenticated evidence and mint a lease atomically for the same
    /// live descriptor. The connector receives this descriptor's raw fd, and
    /// the SO_COOKIE is checked before and after the handshake and revocation
    /// lookup so evidence cannot accidentally be paired with another socket.
    pub(crate) fn issue_from_connector(
        socket: &impl AsRawFd,
        app: &AppSessionContext,
        binding: &StatusBinding,
        connector: &mut impl AuthenticatedKernelQuicConnector,
    ) -> Result<Self, BrokerFault> {
        let cookie = socket_cookie(socket)?;
        let evidence = connector.authenticate_socket(socket.as_raw_fd(), binding)?;
        if socket_cookie(socket)? != cookie {
            return Err(BrokerFault::BackendUnavailable);
        }
        let checked_at = connector.check_revocation(&evidence, binding, binding.now_ms)?;
        if socket_cookie(socket)? != cookie {
            return Err(BrokerFault::BackendUnavailable);
        }
        Self::issue_for_cookie(cookie, app, binding, evidence, checked_at)
    }

    fn issue_for_cookie(
        socket_cookie: u64,
        app: &AppSessionContext,
        binding: &StatusBinding,
        evidence: AuthenticatedHandshakeEvidence,
        revocation_checked_at_ms: u64,
    ) -> Result<Self, BrokerFault> {
        if app.app_instance.is_empty()
            || app.session.is_empty()
            || app.owner.is_empty()
            || binding.attachment_id != app.session
            || binding.caller_id != app.app_instance
            || binding.profile.is_empty()
            || binding.service_id.is_empty()
            || binding.mapping_digest.len() != 64
            || !binding
                .mapping_digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || binding.required_capability != "org.ozma.status.read"
            || binding.max_revocation_age_ms == 0
            || binding.max_revocation_age_ms > MAX_REVOCATION_AGE_MS
        {
            return Err(BrokerFault::Denied);
        }
        if evidence.tls_version != REQUIRED_TLS_VERSION
            || evidence.alpn != REQUIRED_ALPN
            || evidence.server_name != binding.trusted_server_name
            || evidence.peer_spki_sha256 == [0; 32]
            || evidence.tls_exporter == [0; 32]
            || !constant_time_eq(
                &evidence.peer_spki_sha256,
                &decode_sha256_pin(&binding.trusted_peer_pin_sha256)?,
            )
        {
            return Err(BrokerFault::Denied);
        }

        if revocation_checked_at_ms > binding.now_ms
            || binding.now_ms.saturating_sub(revocation_checked_at_ms)
                > binding.max_revocation_age_ms
        {
            return Err(BrokerFault::Denied);
        }
        let expires_at_ms = binding
            .now_ms
            .checked_add(MAX_LEASE_LIFETIME_MS)
            .ok_or(BrokerFault::Unavailable)?;
        Ok(Self {
            socket_cookie,
            attachment_id: app.session.clone(),
            service_id: binding.service_id.clone(),
            caller_id: app.app_instance.clone(),
            owner_id: app.owner.clone(),
            artifact_sha256: app.artifact_sha256.clone(),
            profile: binding.profile.clone(),
            mapping_digest: binding.mapping_digest.to_ascii_lowercase(),
            tls_version: evidence.tls_version,
            server_name: evidence.server_name,
            alpn: evidence.alpn,
            peer_spki_sha256: evidence.peer_spki_sha256,
            tls_exporter: evidence.tls_exporter,
            revocation_checked_at_ms,
            expires_at_ms,
        })
    }

    /// Confirm that the lease still names this exact socket and trusted app
    /// scope. The caller supplies the current policy clock in milliseconds.
    pub fn authorizes_status_read(
        &self,
        socket: &impl AsRawFd,
        app: &AppSessionContext,
        binding: &StatusBinding,
        now_ms: u64,
    ) -> Result<(), BrokerFault> {
        if socket_cookie(socket)? != self.socket_cookie
            || self.attachment_id != app.session
            || self.caller_id != app.app_instance
            || self.owner_id != app.owner
            || self.artifact_sha256 != app.artifact_sha256
            || self.attachment_id != binding.attachment_id
            || self.service_id != binding.service_id
            || self.caller_id != binding.caller_id
            || self.profile != binding.profile
            || self.mapping_digest != binding.mapping_digest.to_ascii_lowercase()
            || binding.required_capability != "org.ozma.status.read"
            || !constant_time_eq(
                &self.peer_spki_sha256,
                &decode_sha256_pin(&binding.trusted_peer_pin_sha256)?,
            )
            || self.server_name != binding.trusted_server_name
            || self.tls_version != REQUIRED_TLS_VERSION
            || self.alpn != REQUIRED_ALPN
            || self.peer_spki_sha256 == [0; 32]
            || self.tls_exporter == [0; 32]
            || self.revocation_checked_at_ms > now_ms
            || now_ms.saturating_sub(self.revocation_checked_at_ms)
                > binding.max_revocation_age_ms
            || binding.max_revocation_age_ms == 0
            || binding.max_revocation_age_ms > MAX_REVOCATION_AGE_MS
            || now_ms >= self.expires_at_ms
        {
            return Err(BrokerFault::BackendUnavailable);
        }
        Ok(())
    }
}

/// Source consulted by a forced-kernel broker policy. Implementations must
/// bind leases to the exact trusted app context and current connection socket.
/// A missing lease is a forced-route failure; no userspace fallback exists.
pub trait KernelQuicLeaseSource {
    fn lease_for_status_read(
        &self,
        app: &AppSessionContext,
        binding: &StatusBinding,
    ) -> Result<Option<KernelQuicConnectionLease>, BrokerFault>;
}

/// Default runtime source until the authenticated connector is composed.
#[derive(Clone, Copy, Debug, Default)]
pub struct UnavailableKernelQuicLeaseSource;

impl KernelQuicLeaseSource for UnavailableKernelQuicLeaseSource {
    fn lease_for_status_read(
        &self,
        _: &AppSessionContext,
        _: &StatusBinding,
    ) -> Result<Option<KernelQuicConnectionLease>, BrokerFault> {
        Ok(None)
    }
}

fn socket_cookie(socket: &impl AsRawFd) -> Result<u64, BrokerFault> {
    #[cfg(target_os = "linux")]
    {
        let mut cookie: u64 = 0;
        let mut length = std::mem::size_of::<u64>() as libc::socklen_t;
        // SAFETY: `cookie` and `length` are writable values of the sizes
        // required by Linux SO_COOKIE; the descriptor is borrowed from the
        // caller and remains valid for this synchronous getsockopt call.
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_COOKIE,
                (&mut cookie as *mut u64).cast(),
                &mut length,
            )
        };
        if result != 0 || length as usize != std::mem::size_of::<u64>() || cookie == 0 {
            return Err(BrokerFault::BackendUnavailable);
        }
        Ok(cookie)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        Err(BrokerFault::BackendUnavailable)
    }
}

fn decode_sha256_pin(pin: &str) -> Result<[u8; 32], BrokerFault> {
    if pin.len() != 64 {
        return Err(BrokerFault::Denied);
    }
    let mut digest = [0_u8; 32];
    for (index, chunk) in pin.as_bytes().chunks_exact(2).enumerate() {
        let high = hex_nibble(chunk[0]).ok_or(BrokerFault::Denied)?;
        let low = hex_nibble(chunk[1]).ok_or(BrokerFault::Denied)?;
        digest[index] = (high << 4) | low;
    }
    Ok(digest)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn constant_time_eq(left: &[u8; 32], right: &[u8; 32]) -> bool {
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (left, right)| difference | (left ^ right))
        == 0
}
