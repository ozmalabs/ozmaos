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
#[allow(dead_code)] // Used when the lease issuer is composed with runtime sockets.
const MAX_LEASE_LIFETIME_MS: u64 = 1_000;

/// Evidence returned by `quic_client_authenticated_handshake` after its
/// system-chain, hostname, TLS 1.3, ALPN and SPKI pin checks have succeeded.
/// Its fields remain crate-private so a broker request or external caller
/// cannot manufacture a successful proof.
#[derive(Clone, Debug)]
#[allow(dead_code)] // No production socket owner constructs evidence yet.
pub(crate) struct AuthenticatedHandshakeEvidence {
    peer_spki_sha256: [u8; 32],
    tls_exporter: [u8; 32],
    tls_version: String,
    alpn: String,
    server_name: String,
}

#[cfg(all(test, feature = "kernel-quic-helper"))]
impl AuthenticatedHandshakeEvidence {
    pub(crate) fn test_fixture(
        peer_spki_sha256: [u8; 32],
        tls_exporter: [u8; 32],
        tls_version: &str,
        alpn: &str,
        server_name: &str,
    ) -> Self {
        Self {
            peer_spki_sha256,
            tls_exporter,
            tls_version: tls_version.to_owned(),
            alpn: alpn.to_owned(),
            server_name: server_name.to_owned(),
        }
    }
}

/// Trusted connector boundary. Implementations must invoke the patched libquic
/// handshake with the supplied descriptor itself, then validate revocation
/// against the returned peer evidence and current root-owned policy. This trait
/// is crate-private: app-facing callers cannot supply handshake evidence.
#[allow(dead_code)] // Implemented by the optional helper; runtime composition remains open.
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

/// Trusted revocation source used by the optional libquic connector. A real
/// implementation must verify freshness and policy authority for this exact
/// pinned peer; the default implementation below always denies issuance.
#[allow(dead_code)] // The default source denies until trusted revocation is wired.
pub(crate) trait KernelQuicRevocationAuthority {
    fn checked_at_ms(
        &mut self,
        peer_spki_sha256: &[u8; 32],
        binding: &StatusBinding,
        now_ms: u64,
    ) -> Result<u64, BrokerFault>;

    /// Issue a scoped permit that must be held through final delivery. A
    /// production authority should back this with a revocation lock or
    /// generation permit; the default adapter derives a bounded fixture token
    /// only so callers have an explicit seam and still recheck freshness.
    fn acquire_permit(
        &mut self,
        peer_spki_sha256: &[u8; 32],
        binding: &StatusBinding,
        now_ms: u64,
    ) -> Result<KernelQuicRevocationPermit, BrokerFault> {
        let checked_at_ms = self.checked_at_ms(peer_spki_sha256, binding, now_ms)?;
        Ok(KernelQuicRevocationPermit {
            peer_spki_sha256: *peer_spki_sha256,
            attachment_id: binding.attachment_id.clone(),
            service_id: binding.service_id.clone(),
            caller_id: binding.caller_id.clone(),
            checked_at_ms,
        })
    }
}

/// Scoped authority evidence that remains bound to the peer and app/status
/// binding until the source's final delivery check.
#[derive(Clone, Debug)]
#[allow(dead_code)] // Used by the optional development source final-delivery path.
pub(crate) struct KernelQuicRevocationPermit {
    peer_spki_sha256: [u8; 32],
    attachment_id: String,
    service_id: String,
    caller_id: String,
    checked_at_ms: u64,
}

impl KernelQuicRevocationPermit {
    #[allow(dead_code)] // Used by the optional development source final-delivery path.
    pub(crate) fn validate(
        &self,
        peer_spki_sha256: &[u8; 32],
        binding: &StatusBinding,
        now_ms: u64,
    ) -> Result<(), BrokerFault> {
        if &self.peer_spki_sha256 != peer_spki_sha256
            || self.attachment_id != binding.attachment_id
            || self.service_id != binding.service_id
            || self.caller_id != binding.caller_id
            || self.checked_at_ms > now_ms
            || now_ms.saturating_sub(self.checked_at_ms) > binding.max_revocation_age_ms
        {
            return Err(BrokerFault::BackendUnavailable);
        }
        Ok(())
    }
}

/// Fail-closed revocation authority until a signed/current feed is composed.
#[derive(Clone, Copy, Debug, Default)]
#[allow(dead_code)] // Constructed by runtime composition when the helper is selected.
pub(crate) struct UnavailableKernelQuicRevocationAuthority;

impl KernelQuicRevocationAuthority for UnavailableKernelQuicRevocationAuthority {
    fn checked_at_ms(
        &mut self,
        _: &[u8; 32],
        _: &StatusBinding,
        _: u64,
    ) -> Result<u64, BrokerFault> {
        Err(BrokerFault::BackendUnavailable)
    }
}

/// Adapter for the pinned candidate's authenticated GnuTLS helper. The caller
/// must pass an already-connected candidate QUIC socket; this adapter never
/// opens arbitrary network sockets or reads peer policy from app requests.
#[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
pub(crate) struct LibquicAuthenticatedKernelConnector<R> {
    revocation: R,
}

#[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
impl<R> LibquicAuthenticatedKernelConnector<R> {
    pub(crate) fn new(revocation: R) -> Self {
        Self { revocation }
    }

    pub(crate) fn check_peer_revocation(
        &mut self,
        peer_spki_sha256: &[u8; 32],
        binding: &StatusBinding,
        now_ms: u64,
    ) -> Result<u64, BrokerFault>
    where
        R: KernelQuicRevocationAuthority,
    {
        self.revocation
            .checked_at_ms(peer_spki_sha256, binding, now_ms)
    }

    pub(crate) fn acquire_peer_permit(
        &mut self,
        peer_spki_sha256: &[u8; 32],
        binding: &StatusBinding,
        now_ms: u64,
    ) -> Result<KernelQuicRevocationPermit, BrokerFault>
    where
        R: KernelQuicRevocationAuthority,
    {
        self.revocation
            .acquire_permit(peer_spki_sha256, binding, now_ms)
    }
}

#[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
#[repr(C)]
struct RawAuthenticatedPeerEvidence {
    version: u32,
    peer_spki_sha256: [u8; 32],
    exporter: [u8; 32],
    tls_version: [libc::c_char; 16],
    alpn: [libc::c_char; 64],
    server_name: [libc::c_char; 256],
}

#[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
#[link(name = "quic")]
unsafe extern "C" {
    fn quic_client_authenticated_handshake(
        socket_fd: libc::c_int,
        hostname: *const libc::c_char,
        expected_alpn: *const libc::c_char,
        expected_spki_sha256: *const u8,
        evidence: *mut RawAuthenticatedPeerEvidence,
    ) -> libc::c_int;
}

#[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
impl<R: KernelQuicRevocationAuthority> AuthenticatedKernelQuicConnector
    for LibquicAuthenticatedKernelConnector<R>
{
    fn authenticate_socket(
        &mut self,
        socket_fd: RawFd,
        binding: &StatusBinding,
    ) -> Result<AuthenticatedHandshakeEvidence, BrokerFault> {
        use std::ffi::CString;

        if binding.trusted_server_name.is_empty()
            || binding.trusted_server_name.len() > 255
            || binding.trusted_server_name.as_bytes().contains(&0)
        {
            return Err(BrokerFault::Denied);
        }
        let hostname =
            CString::new(binding.trusted_server_name.as_str()).map_err(|_| BrokerFault::Denied)?;
        let alpn = CString::new(REQUIRED_ALPN).expect("constant ALPN has no NUL");
        let pin = decode_sha256_pin(&binding.trusted_peer_pin_sha256)?;
        // All fields are fixed-width integers or byte arrays. The C helper
        // clears this object on failure and returns evidence only on success.
        let mut raw: RawAuthenticatedPeerEvidence = unsafe { std::mem::zeroed() };
        // SAFETY: the helper accepts a borrowed socket fd, NUL-terminated
        // policy strings, a 32-byte pin, and a writable fixed-layout result.
        // The selected optional feature requires the patched libquic symbol.
        let result = unsafe {
            quic_client_authenticated_handshake(
                socket_fd,
                hostname.as_ptr(),
                alpn.as_ptr(),
                pin.as_ptr(),
                &mut raw,
            )
        };
        if result != 0 || raw.version != 1 {
            return Err(BrokerFault::BackendUnavailable);
        }
        let evidence = AuthenticatedHandshakeEvidence {
            peer_spki_sha256: raw.peer_spki_sha256,
            tls_exporter: raw.exporter,
            tls_version: bounded_c_string(&raw.tls_version).ok_or(BrokerFault::Denied)?,
            alpn: bounded_c_string(&raw.alpn).ok_or(BrokerFault::Denied)?,
            server_name: bounded_c_string(&raw.server_name).ok_or(BrokerFault::Denied)?,
        };
        if evidence.tls_version != REQUIRED_TLS_VERSION
            || evidence.alpn != REQUIRED_ALPN
            || evidence.server_name != binding.trusted_server_name
            || !constant_time_eq(&evidence.peer_spki_sha256, &pin)
            || evidence.tls_exporter == [0; 32]
        {
            return Err(BrokerFault::Denied);
        }
        Ok(evidence)
    }

    fn check_revocation(
        &mut self,
        evidence: &AuthenticatedHandshakeEvidence,
        binding: &StatusBinding,
        now_ms: u64,
    ) -> Result<u64, BrokerFault> {
        self.revocation
            .checked_at_ms(&evidence.peer_spki_sha256, binding, now_ms)
    }
}

#[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
fn bounded_c_string<const N: usize>(value: &[libc::c_char; N]) -> Option<String> {
    let bytes = unsafe { std::slice::from_raw_parts(value.as_ptr().cast::<u8>(), N) };
    let end = bytes.iter().position(|byte| *byte == 0)?;
    if end == 0 {
        return None;
    }
    std::str::from_utf8(&bytes[..end]).ok().map(str::to_owned)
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

/// Unforgeable selector evidence minted only after the lease has been checked
/// against the source-owned QUIC socket and current app/status binding. The
/// source keeps that socket alive through the subsequent stream read.
#[derive(Clone, Debug)]
pub struct KernelQuicStatusToken {
    #[allow(dead_code)] // Read by the optional Linux QUIC status-source composition.
    socket_cookie: u64,
    attachment_id: String,
    service_id: String,
    caller_id: String,
    profile: String,
    mapping_digest: String,
    peer_spki_sha256: [u8; 32],
    expires_at_ms: u64,
}

impl KernelQuicConnectionLease {
    #[allow(dead_code)] // Read by the optional Linux status-source revocation checks.
    pub(crate) fn peer_spki_sha256(&self) -> [u8; 32] {
        self.peer_spki_sha256
    }

    #[allow(dead_code)] // Used by the optional Linux status-source lease path.
    pub(crate) fn ensure_live_at(&self, now_ms: u64) -> Result<(), BrokerFault> {
        if now_ms >= self.expires_at_ms {
            return Err(BrokerFault::BackendUnavailable);
        }
        Ok(())
    }

    /// Acquire authenticated evidence and mint a lease atomically for the same
    /// live descriptor. The connector receives this descriptor's raw fd, and
    /// the SO_COOKIE is checked before and after the handshake and revocation
    /// lookup so evidence cannot accidentally be paired with another socket.
    #[allow(dead_code)] // The runtime socket owner has not been implemented yet.
    pub(crate) fn issue_from_connector(
        socket: &impl AsRawFd,
        app: &AppSessionContext,
        binding: &StatusBinding,
        clock: impl FnOnce() -> Result<u64, BrokerFault>,
        connector: &mut impl AuthenticatedKernelQuicConnector,
    ) -> Result<Self, BrokerFault> {
        let mut current_binding = binding.clone();
        let cookie = socket_cookie(socket)?;
        let evidence = connector.authenticate_socket(socket.as_raw_fd(), &current_binding)?;
        if socket_cookie(socket)? != cookie {
            return Err(BrokerFault::BackendUnavailable);
        }
        // Start the one-second lease only after authentication. The revocation
        // check must observe this same fresh timestamp, even for slow handshakes.
        let now_ms = clock()?;
        if now_ms < binding.now_ms {
            return Err(BrokerFault::BackendUnavailable);
        }
        current_binding.now_ms = now_ms;
        let checked_at = connector.check_revocation(&evidence, &current_binding, now_ms)?;
        if socket_cookie(socket)? != cookie {
            return Err(BrokerFault::BackendUnavailable);
        }
        Self::issue_for_cookie(cookie, app, &current_binding, evidence, checked_at)
    }

    #[allow(dead_code)] // Called only after the authenticated connector is composed.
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
            || binding.trusted_peer_identity
                != authenticated_peer_identity(&evidence.peer_spki_sha256)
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
        if self.attachment_id != app.session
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
        {
            return Err(BrokerFault::Denied);
        }
        if socket_cookie(socket)? != self.socket_cookie
            || self.revocation_checked_at_ms > now_ms
            || now_ms.saturating_sub(self.revocation_checked_at_ms) > binding.max_revocation_age_ms
            || binding.max_revocation_age_ms == 0
            || binding.max_revocation_age_ms > MAX_REVOCATION_AGE_MS
            || now_ms >= self.expires_at_ms
        {
            return Err(BrokerFault::BackendUnavailable);
        }
        Ok(())
    }

    #[allow(dead_code)] // Used by the optional Linux status-source lease path.
    pub(crate) fn status_token(
        &self,
        socket: &impl AsRawFd,
        app: &AppSessionContext,
        binding: &StatusBinding,
        now_ms: u64,
    ) -> Result<KernelQuicStatusToken, BrokerFault> {
        self.authorizes_status_read(socket, app, binding, now_ms)?;
        Ok(KernelQuicStatusToken {
            socket_cookie: self.socket_cookie,
            attachment_id: self.attachment_id.clone(),
            service_id: self.service_id.clone(),
            caller_id: self.caller_id.clone(),
            profile: self.profile.clone(),
            mapping_digest: self.mapping_digest.clone(),
            peer_spki_sha256: self.peer_spki_sha256,
            expires_at_ms: self.expires_at_ms,
        })
    }
}

impl KernelQuicStatusToken {
    #[allow(dead_code)] // Read by the optional Linux status-source composition.
    pub(crate) fn socket_cookie(&self) -> u64 {
        self.socket_cookie
    }

    #[allow(dead_code)] // Used by the optional Linux status-source lease path.
    pub(crate) fn authorizes_socket(&self, socket: &impl AsRawFd) -> Result<(), BrokerFault> {
        if socket_cookie(socket)? != self.socket_cookie {
            return Err(BrokerFault::BackendUnavailable);
        }
        Ok(())
    }

    pub(crate) fn authorizes_binding(
        &self,
        binding: &StatusBinding,
        now_ms: u64,
    ) -> Result<(), BrokerFault> {
        if self.attachment_id != binding.attachment_id
            || self.service_id != binding.service_id
            || self.caller_id != binding.caller_id
            || self.profile != binding.profile
            || self.mapping_digest != binding.mapping_digest.to_ascii_lowercase()
            || !constant_time_eq(
                &self.peer_spki_sha256,
                &decode_sha256_pin(&binding.trusted_peer_pin_sha256)?,
            )
        {
            return Err(BrokerFault::Denied);
        }
        if now_ms >= self.expires_at_ms {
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
    for (index, destination) in digest.iter_mut().enumerate() {
        let offset = index * 2;
        let bytes = pin.as_bytes();
        let high = hex_nibble(bytes[offset]).ok_or(BrokerFault::Denied)?;
        let low = hex_nibble(bytes[offset + 1]).ok_or(BrokerFault::Denied)?;
        *destination = (high << 4) | low;
    }
    Ok(digest)
}

/// A v1 authenticated peer identity is the canonical lowercase SHA-256 of the
/// peer's authenticated SPKI. Display names and policy-supplied labels alone
/// are not identities because a caller could otherwise bind a friendly string
/// to a different key.
fn authenticated_peer_identity(peer_spki_sha256: &[u8; 32]) -> String {
    let digest = peer_spki_sha256
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("spki-sha256:{digest}")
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
        .fold(0_u8, |difference, (left, right)| {
            difference | (left ^ right)
        })
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(identity: String, pin: String) -> StatusBinding {
        StatusBinding {
            attachment_id: "session-1".into(),
            service_id: "status-service".into(),
            caller_id: "app-instance-1".into(),
            profile: "org.ozma.indicators/1".into(),
            required_capability: "org.ozma.status.read".into(),
            mapping_digest: "a".repeat(64),
            trusted_peer_identity: identity,
            trusted_server_name: "server.test".into(),
            trusted_peer_pin_sha256: pin,
            now_ms: 100,
            max_revocation_age_ms: MAX_REVOCATION_AGE_MS,
        }
    }

    #[test]
    fn authenticated_peer_identity_must_match_the_pinned_spki() {
        let peer_spki_sha256 = [0x42; 32];
        let identity = authenticated_peer_identity(&peer_spki_sha256);
        let pin = identity.strip_prefix("spki-sha256:").unwrap().to_owned();
        let app = AppSessionContext {
            app_instance: "app-instance-1".into(),
            session: "session-1".into(),
            owner: "owner-1".into(),
            artifact_sha256: None,
            session_log_limits: None,
            settings: None,
        };
        let evidence = AuthenticatedHandshakeEvidence {
            peer_spki_sha256,
            tls_exporter: [0x24; 32],
            tls_version: REQUIRED_TLS_VERSION.into(),
            alpn: REQUIRED_ALPN.into(),
            server_name: "server.test".into(),
        };

        let mismatched = binding("spki-sha256:".to_owned() + &"00".repeat(32), pin.clone());
        assert!(matches!(
            KernelQuicConnectionLease::issue_for_cookie(
                7,
                &app,
                &mismatched,
                evidence.clone(),
                100
            ),
            Err(BrokerFault::Denied)
        ));

        let matching = binding(identity, pin);
        assert!(
            KernelQuicConnectionLease::issue_for_cookie(7, &app, &matching, evidence, 100).is_ok()
        );
    }
}
