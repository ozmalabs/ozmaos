//! Context-bound forced-kernel status source.
//!
//! The default source is unavailable. A positive development source is only
//! constructed by loading an explicitly development-only, root-owned policy
//! that pins a QUIC endpoint, TLS name, SPKI and expiring test revocation
//! fixture. It opens one kernel QUIC socket per StatusRead, leases that exact
//! socket after the authenticated helper handshake, and reads one bounded
//! status response from a bidirectional QUIC stream.

use crate::app_session::AppSessionContext;
use crate::broker::BrokerFault;
use crate::forced_kernel_status::StatusBinding;
use crate::forced_kernel_status_broker::ForcedKernelStatusSource;
use crate::status_broker::StatusSnapshot;

#[derive(Clone, Copy, Debug, Default)]
pub struct UnavailableKernelQuicStatusSource;

impl ForcedKernelStatusSource<AppSessionContext> for UnavailableKernelQuicStatusSource {
    fn snapshot_for(
        &mut self,
        _: &AppSessionContext,
        _: &StatusBinding,
        _: Option<&crate::kernel_quic_lease::KernelQuicStatusToken>,
    ) -> Result<StatusSnapshot, BrokerFault> {
        Err(BrokerFault::BackendUnavailable)
    }

    fn classification(&self) -> &'static str {
        "unavailable"
    }
}

#[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
mod development {
    use super::*;
    use crate::kernel_quic_lease::{
        KernelQuicConnectionLease, KernelQuicRevocationAuthority,
        LibquicAuthenticatedKernelConnector,
    };
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};
    use std::fs::{self, File, OpenOptions};
    use std::io::Read;
    use std::net::Ipv4Addr;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    const MAX_POLICY_BYTES: u64 = 16 * 1024;
    const MAX_REQUEST_BYTES: usize = 4096;
    const MAX_RESPONSE_BYTES: usize = 8192;
    // Until mapping bootstrap is composed, the development route carries a
    // fixed sentinel. This binds the local lease consistently but is not a
    // negotiated descriptor digest and cannot qualify mapping selection.
    const DEVELOPMENT_MAPPING_DIGEST: &str =
        "0000000000000000000000000000000000000000000000000000000000000000";
    const IPPROTO_QUIC: libc::c_int = 261;
    const SOL_QUIC: libc::c_int = 288;
    const QUIC_SOCKOPT_TRANSPORT_PARAM: libc::c_int = 8;
    // Selected candidate UAPI `modules/include/uapi/linux/quic.h`
    // (quic-a8132140...): STREAM_NEW=MSG_SYN, STREAM_FIN=MSG_FIN,
    // DATAGRAM=MSG_RST. The names are QUIC-specific aliases of generic bits.
    const MSG_QUIC_STREAM_NEW: u32 = 0x400;
    const MSG_QUIC_STREAM_FIN: u32 = 0x200;
    const MSG_QUIC_DATAGRAM: u32 = 0x2000;

    fn debug_stage(stage: &str, error: &BrokerFault) {
        if std::env::var_os("OZMA_QUIC_STATUS_DEBUG").is_some() {
            eprintln!("kernel_quic_status_stage={stage} fault={error:?}");
        }
    }

    fn debug_system_error(stage: &str) {
        if std::env::var_os("OZMA_QUIC_STATUS_DEBUG").is_some() {
            eprintln!(
                "kernel_quic_status_stage={stage} os_error={}",
                std::io::Error::last_os_error()
            );
        }
    }

    fn debug_snapshot_time(captured_at_ms: u64, observed_at_ms: u64) {
        if std::env::var_os("OZMA_QUIC_STATUS_DEBUG").is_some() {
            eprintln!(
                "kernel_quic_status_snapshot_time captured_at_ms={captured_at_ms} observed_at_ms={observed_at_ms}"
            );
        }
    }

    #[repr(C)]
    struct QuicTransportParam {
        remote: u8,
        disable_active_migration: u8,
        grease_quic_bit: u8,
        stateless_reset: u8,
        disable_1rtt_encryption: u8,
        disable_compatible_version: u8,
        active_connection_id_limit: u8,
        ack_delay_exponent: u8,
        max_datagram_frame_size: u16,
        max_udp_payload_size: u16,
        max_idle_timeout: u32,
        max_ack_delay: u32,
        max_streams_bidi: u16,
        max_streams_uni: u16,
        max_data: u64,
        max_stream_data_bidi_local: u64,
        max_stream_data_bidi_remote: u64,
        max_stream_data_uni: u64,
    }

    #[link(name = "quic")]
    unsafe extern "C" {
        fn quic_sendmsg(
            fd: libc::c_int,
            data: *const libc::c_void,
            len: usize,
            sid: i64,
            flags: u32,
        ) -> isize;
        fn quic_recvmsg(
            fd: libc::c_int,
            data: *mut libc::c_void,
            len: usize,
            sid: *mut i64,
            flags: *mut u32,
        ) -> isize;
    }

    #[derive(Clone, Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct DevelopmentPolicy {
        format: u32,
        classification: String,
        qualification: String,
        mode: String,
        endpoint_ipv4: String,
        endpoint_port: u16,
        profile: String,
        service_id: String,
        trusted_peer_identity: String,
        trusted_server_name: String,
        trusted_peer_pin_sha256: String,
        revocation: DevelopmentRevocation,
    }

    #[derive(Clone, Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct DevelopmentRevocation {
        mode: String,
        valid_from_ms: u64,
        valid_until_ms: u64,
        revoked_peer_pins_sha256: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct StatusResponse {
        protocol_version: u32,
        request_id: String,
        result: StatusPayload,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct StatusPayload {
        profile: String,
        generation: u64,
        sequence: u64,
        captured_at_ms: u64,
        flags_v1: Vec<u8>,
    }

    #[derive(Serialize)]
    struct StatusRequest<'a> {
        protocol_version: u32,
        request_id: &'a str,
        operation: &'static str,
        payload: StatusRequestPayload<'a>,
    }

    #[derive(Serialize)]
    struct StatusRequestPayload<'a> {
        profile: &'a str,
    }

    pub struct DevelopmentKernelQuicStatusSource {
        policy: DevelopmentPolicy,
        connector: LibquicAuthenticatedKernelConnector<DevelopmentFixtureRevocationAuthority>,
        pending: Option<PendingStatusConnection>,
        last_clock_ms: u64,
        #[cfg(test)]
        status_request_attempts: u64,
    }

    /// Development-only policy derived from the same root-owned file as the
    /// source. It binds the authenticated app session to the configured
    /// service and peer profile; production authority is intentionally absent.
    pub struct DevelopmentKernelStatusPolicy {
        policy: DevelopmentPolicy,
    }

    impl DevelopmentKernelStatusPolicy {
        pub fn load_root_owned(
            path: impl Into<PathBuf>,
            owner_uid: u32,
        ) -> Result<Self, BrokerFault> {
            let policy = read_policy(&path.into(), owner_uid)?;
            validate_policy(&policy)?;
            Ok(Self { policy })
        }

        pub fn from_source(source: &DevelopmentKernelQuicStatusSource) -> Self {
            Self {
                policy: source.policy.clone(),
            }
        }
    }

    impl crate::forced_kernel_status_broker::ForcedKernelStatusPolicy<AppSessionContext>
        for DevelopmentKernelStatusPolicy
    {
        fn granted_capabilities(&self, _: &AppSessionContext) -> &[String] {
            static GRANTS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
            GRANTS.get_or_init(|| vec!["org.ozma.status.read".to_owned()])
        }

        fn binding_for(
            &self,
            context: &AppSessionContext,
            requested_profile: &str,
        ) -> Result<StatusBinding, BrokerFault> {
            if requested_profile != self.policy.profile
                || context.session.is_empty()
                || context.app_instance.is_empty()
            {
                return Err(BrokerFault::Denied);
            }
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| BrokerFault::BackendUnavailable)?
                .as_millis()
                .try_into()
                .map_err(|_| BrokerFault::BackendUnavailable)?;
            Ok(StatusBinding {
                attachment_id: context.session.clone(),
                service_id: self.policy.service_id.clone(),
                caller_id: context.app_instance.clone(),
                profile: requested_profile.to_owned(),
                required_capability: "org.ozma.status.read".to_owned(),
                mapping_digest: DEVELOPMENT_MAPPING_DIGEST.to_owned(),
                trusted_peer_identity: self.policy.trusted_peer_identity.clone(),
                trusted_server_name: self.policy.trusted_server_name.clone(),
                trusted_peer_pin_sha256: self.policy.trusted_peer_pin_sha256.clone(),
                now_ms,
                max_revocation_age_ms: self
                    .policy
                    .revocation
                    .valid_until_ms
                    .saturating_sub(self.policy.revocation.valid_from_ms)
                    .min(5_000),
            })
        }

        fn backend_token(
            &self,
            _: &AppSessionContext,
        ) -> Result<Option<crate::forced_kernel_status::BackendToken>, BrokerFault> {
            Ok(None)
        }
    }

    struct PendingStatusConnection {
        socket: QuicClientSocket,
        lease: KernelQuicConnectionLease,
        token: crate::kernel_quic_lease::KernelQuicStatusToken,
        permit: crate::kernel_quic_lease::KernelQuicRevocationPermit,
    }

    impl DevelopmentKernelQuicStatusSource {
        /// Load the only positive runtime source. The file and its parent must
        /// be root-owned, non-writable by group/other, and selected explicitly
        /// by the development runtime configuration.
        pub fn load_root_owned(
            path: impl Into<PathBuf>,
            owner_uid: u32,
        ) -> Result<Self, BrokerFault> {
            let path = path.into();
            let policy = read_policy(&path, owner_uid)?;
            validate_policy(&policy)?;
            let connector =
                LibquicAuthenticatedKernelConnector::new(DevelopmentFixtureRevocationAuthority {
                    path: path.clone(),
                    owner_uid,
                });
            Ok(Self {
                policy,
                connector,
                pending: None,
                last_clock_ms: 0,
                #[cfg(test)]
                status_request_attempts: 0,
            })
        }

        /// Use the host's Unix clock for revocation windows and reject clock
        /// rollback or a host clock older than the policy binding's timestamp.
        fn trusted_now_ms(
            last_clock_ms: &mut u64,
            binding_now_ms: u64,
        ) -> Result<u64, BrokerFault> {
            let observed = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| BrokerFault::BackendUnavailable)?
                .as_millis()
                .try_into()
                .map_err(|_| BrokerFault::BackendUnavailable)?;
            if observed < binding_now_ms || observed < *last_clock_ms {
                return Err(BrokerFault::BackendUnavailable);
            }
            *last_clock_ms = observed;
            Ok(observed)
        }

        fn validate_binding(&self, binding: &StatusBinding) -> Result<(), BrokerFault> {
            if binding.profile != self.policy.profile
                || binding.service_id != self.policy.service_id
                || binding.trusted_peer_identity != self.policy.trusted_peer_identity
                || binding.trusted_server_name != self.policy.trusted_server_name
                || binding.mapping_digest != DEVELOPMENT_MAPPING_DIGEST
                || !binding
                    .trusted_peer_pin_sha256
                    .eq_ignore_ascii_case(&self.policy.trusted_peer_pin_sha256)
            {
                return Err(BrokerFault::Denied);
            }
            Ok(())
        }
    }

    impl ForcedKernelStatusSource<AppSessionContext> for DevelopmentKernelQuicStatusSource {
        fn authorize_for_status_read(
            &mut self,
            app: &AppSessionContext,
            binding: &StatusBinding,
        ) -> Result<Option<crate::kernel_quic_lease::KernelQuicStatusToken>, BrokerFault> {
            self.pending = None;
            self.validate_binding(binding)?;
            let now_ms = Self::trusted_now_ms(&mut self.last_clock_ms, binding.now_ms)?;
            let mut current_binding = binding.clone();
            current_binding.now_ms = now_ms;
            let endpoint = self
                .policy
                .endpoint_ipv4
                .parse::<Ipv4Addr>()
                .map_err(|_| BrokerFault::Unavailable)?;
            let socket = QuicClientSocket::connect(endpoint, self.policy.endpoint_port).map_err(
                |error| {
                    debug_stage("socket_connect", &error);
                    error
                },
            )?;
            let lease = KernelQuicConnectionLease::issue_from_connector(
                &socket.file,
                app,
                &current_binding,
                now_ms,
                &mut self.connector,
            )
            .map_err(|error| {
                debug_stage("authenticated_lease", &error);
                error
            })?;
            let token = lease.status_token(&socket.file, app, &current_binding, now_ms)?;
            let permit = self
                .connector
                .acquire_peer_permit(&lease.peer_spki_sha256(), &current_binding, now_ms)
                .map_err(|error| {
                    debug_stage("revocation_permit", &error);
                    error
                })?;
            self.pending = Some(PendingStatusConnection {
                socket,
                lease,
                token: token.clone(),
                permit,
            });
            Ok(Some(token))
        }

        fn snapshot_for(
            &mut self,
            app: &AppSessionContext,
            binding: &StatusBinding,
            token: Option<&crate::kernel_quic_lease::KernelQuicStatusToken>,
        ) -> Result<StatusSnapshot, BrokerFault> {
            self.validate_binding(binding)?;
            let now_ms = Self::trusted_now_ms(&mut self.last_clock_ms, binding.now_ms)?;
            let mut current_binding = binding.clone();
            current_binding.now_ms = now_ms;
            let pending = self
                .pending
                .as_ref()
                .ok_or(BrokerFault::BackendUnavailable)?;
            let token = token.ok_or(BrokerFault::BackendUnavailable)?;
            token.authorizes_binding(&current_binding, now_ms)?;
            token.authorizes_socket(&pending.socket.file)?;
            pending.lease.authorizes_status_read(
                &pending.socket.file,
                app,
                &current_binding,
                now_ms,
            )?;
            if token.socket_cookie() != pending.token.socket_cookie() {
                return Err(BrokerFault::BackendUnavailable);
            }
            pending.lease.ensure_live_at(now_ms)?;
            pending
                .permit
                .validate(&pending.lease.peer_spki_sha256(), &current_binding, now_ms)?;
            #[cfg(test)]
            {
                self.status_request_attempts = self.status_request_attempts.saturating_add(1);
            }
            let snapshot = pending
                .socket
                .request_status(&current_binding)
                .map_err(|error| {
                    debug_stage("status_request", &error);
                    error
                })?;
            let after_io_ms = Self::trusted_now_ms(&mut self.last_clock_ms, now_ms)?;
            debug_snapshot_time(snapshot.captured_at_ms, after_io_ms);
            if snapshot.captured_at_ms > after_io_ms {
                return Err(BrokerFault::Denied);
            }
            let mut after_io_binding = binding.clone();
            after_io_binding.now_ms = after_io_ms;
            pending.lease.authorizes_status_read(
                &pending.socket.file,
                app,
                &after_io_binding,
                after_io_ms,
            )?;
            // Re-read the authority fixture after the response so revocation
            // changes made during I/O fail this response closed.
            let peer = pending.lease.peer_spki_sha256();
            let checked =
                self.connector
                    .check_peer_revocation(&peer, &after_io_binding, after_io_ms)?;
            if checked > after_io_ms
                || after_io_ms.saturating_sub(checked) > binding.max_revocation_age_ms
            {
                return Err(BrokerFault::BackendUnavailable);
            }
            pending
                .permit
                .validate(&peer, &after_io_binding, after_io_ms)?;
            Ok(snapshot)
        }

        fn refresh_binding_time(
            &mut self,
            _: &AppSessionContext,
            binding: &mut StatusBinding,
        ) -> Result<(), BrokerFault> {
            binding.now_ms = Self::trusted_now_ms(&mut self.last_clock_ms, binding.now_ms)?;
            Ok(())
        }

        fn confirm_status_delivery(
            &mut self,
            app: &AppSessionContext,
            binding: &StatusBinding,
            token: Option<&crate::kernel_quic_lease::KernelQuicStatusToken>,
        ) -> Result<(), BrokerFault> {
            self.validate_binding(binding)?;
            let now_ms = Self::trusted_now_ms(&mut self.last_clock_ms, binding.now_ms)?;
            let mut current_binding = binding.clone();
            current_binding.now_ms = now_ms;
            let Some(token) = token else {
                self.pending = None;
                return Err(BrokerFault::BackendUnavailable);
            };
            let Some(pending) = self.pending.take() else {
                return Err(BrokerFault::BackendUnavailable);
            };
            token.authorizes_binding(&current_binding, now_ms)?;
            token.authorizes_socket(&pending.socket.file)?;
            pending.lease.authorizes_status_read(
                &pending.socket.file,
                app,
                &current_binding,
                now_ms,
            )?;
            let peer = pending.lease.peer_spki_sha256();
            let permit = self
                .connector
                .acquire_peer_permit(&peer, &current_binding, now_ms)?;
            permit.validate(&peer, &current_binding, now_ms)?;
            Ok(())
        }

        fn classification(&self) -> &'static str {
            "development-only"
        }
    }

    struct QuicClientSocket {
        file: File,
        stream_id: i64,
    }

    impl QuicClientSocket {
        fn connect(endpoint: Ipv4Addr, port: u16) -> Result<Self, BrokerFault> {
            use std::os::fd::FromRawFd;
            let fd = unsafe {
                libc::socket(
                    libc::AF_INET,
                    libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                    IPPROTO_QUIC,
                )
            };
            if fd < 0 {
                debug_system_error("socket_create");
                return Err(BrokerFault::BackendUnavailable);
            }
            // SAFETY: `socket` returned a new owned descriptor.
            let file = unsafe { File::from_raw_fd(fd) };
            let timeout = libc::timeval {
                tv_sec: 5,
                tv_usec: 0,
            };
            for option in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
                let result = unsafe {
                    libc::setsockopt(
                        file.as_raw_fd(),
                        libc::SOL_SOCKET,
                        option,
                        (&timeout as *const libc::timeval).cast(),
                        std::mem::size_of_val(&timeout) as libc::socklen_t,
                    )
                };
                if result != 0 {
                    debug_system_error("socket_timeout");
                    return Err(BrokerFault::BackendUnavailable);
                }
            }
            let params = QuicTransportParam {
                // Match the pinned candidate's passing kernel-client fixture:
                // a zero-initialized UAPI struct with only this field set.
                remote: 0,
                disable_active_migration: 0,
                grease_quic_bit: 0,
                stateless_reset: 0,
                disable_1rtt_encryption: 0,
                disable_compatible_version: 0,
                active_connection_id_limit: 0,
                ack_delay_exponent: 0,
                max_datagram_frame_size: 1400,
                max_udp_payload_size: 0,
                max_idle_timeout: 0,
                max_ack_delay: 0,
                max_streams_bidi: 0,
                max_streams_uni: 0,
                max_data: 0,
                max_stream_data_bidi_local: 0,
                max_stream_data_bidi_remote: 0,
                max_stream_data_uni: 0,
            };
            let peer = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: port.to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(endpoint.octets()),
                },
                sin_zero: [0; 8],
            };
            let result = unsafe {
                libc::connect(
                    file.as_raw_fd(),
                    (&peer as *const libc::sockaddr_in).cast(),
                    std::mem::size_of_val(&peer) as libc::socklen_t,
                )
            };
            if result != 0 {
                debug_system_error("socket_connect_syscall");
                return Err(BrokerFault::BackendUnavailable);
            }
            // Match the candidate's working client: connect the QUIC socket
            // first, then apply transport parameters to its peer association.
            let set_result = unsafe {
                libc::setsockopt(
                    file.as_raw_fd(),
                    SOL_QUIC,
                    QUIC_SOCKOPT_TRANSPORT_PARAM,
                    (&params as *const QuicTransportParam).cast(),
                    std::mem::size_of_val(&params) as libc::socklen_t,
                )
            };
            if set_result != 0 {
                debug_system_error("socket_transport_parameters");
                return Err(BrokerFault::BackendUnavailable);
            }
            Ok(Self { file, stream_id: 0 })
        }

        fn request_status(&self, binding: &StatusBinding) -> Result<StatusSnapshot, BrokerFault> {
            let mut hash = Sha256::new();
            hash.update(b"OZMAOS-STATUS-REQUEST\0v1\0");
            hash.update(binding.attachment_id.as_bytes());
            hash.update(binding.caller_id.as_bytes());
            hash.update(binding.now_ms.to_be_bytes());
            let request_id = format!("{:x}", hash.finalize());
            let request = serde_json::to_vec(&StatusRequest {
                protocol_version: 1,
                request_id: &request_id,
                operation: "status_read",
                payload: StatusRequestPayload {
                    profile: &binding.profile,
                },
            })
            .map_err(|_| BrokerFault::Unavailable)?;
            if request.is_empty() || request.len() > MAX_REQUEST_BYTES {
                return Err(BrokerFault::ResourceExhausted);
            }
            let sent = unsafe {
                quic_sendmsg(
                    self.file.as_raw_fd(),
                    request.as_ptr().cast(),
                    request.len(),
                    self.stream_id,
                    MSG_QUIC_STREAM_NEW | MSG_QUIC_STREAM_FIN,
                )
            };
            if sent != request.len() as isize {
                return Err(BrokerFault::BackendUnavailable);
            }
            let mut response = Vec::with_capacity(1024);
            let mut stream_id = self.stream_id;
            let mut finished = false;
            while !finished {
                if response.len() >= MAX_RESPONSE_BYTES {
                    return Err(BrokerFault::ResourceExhausted);
                }
                let mut buffer = [0_u8; 1024];
                let mut flags = 0_u32;
                let read = unsafe {
                    quic_recvmsg(
                        self.file.as_raw_fd(),
                        buffer.as_mut_ptr().cast(),
                        buffer.len(),
                        &mut stream_id,
                        &mut flags,
                    )
                };
                if read <= 0 || stream_id != self.stream_id || flags & MSG_QUIC_DATAGRAM != 0 {
                    return Err(BrokerFault::BackendUnavailable);
                }
                let read = read as usize;
                if response.len().saturating_add(read) > MAX_RESPONSE_BYTES {
                    return Err(BrokerFault::ResourceExhausted);
                }
                response.extend_from_slice(&buffer[..read]);
                finished = flags & MSG_QUIC_STREAM_FIN != 0;
            }
            let response: StatusResponse =
                serde_json::from_slice(&response).map_err(|_| BrokerFault::InvalidRequest)?;
            if response.protocol_version != 1 || response.request_id != request_id {
                return Err(BrokerFault::Denied);
            }
            let value = response.result;
            if value.profile != binding.profile
                || value.generation == 0
                || value.sequence == 0
                || value.flags_v1.len() != 1
            {
                return Err(BrokerFault::Denied);
            }
            Ok(StatusSnapshot {
                profile: value.profile,
                generation: value.generation,
                sequence: value.sequence,
                captured_at_ms: value.captured_at_ms,
                flags_v1: value.flags_v1,
            })
        }
    }

    struct DevelopmentFixtureRevocationAuthority {
        path: PathBuf,
        owner_uid: u32,
    }

    impl KernelQuicRevocationAuthority for DevelopmentFixtureRevocationAuthority {
        fn checked_at_ms(
            &mut self,
            peer_spki_sha256: &[u8; 32],
            binding: &StatusBinding,
            now_ms: u64,
        ) -> Result<u64, BrokerFault> {
            let policy = read_policy(&self.path, self.owner_uid)?;
            validate_policy(&policy)?;
            if policy.profile != binding.profile
                || policy.service_id != binding.service_id
                || !policy
                    .trusted_peer_pin_sha256
                    .eq_ignore_ascii_case(&hex(peer_spki_sha256))
                || now_ms < policy.revocation.valid_from_ms
                || now_ms >= policy.revocation.valid_until_ms
                || policy
                    .revocation
                    .revoked_peer_pins_sha256
                    .iter()
                    .any(|pin| pin.eq_ignore_ascii_case(&hex(peer_spki_sha256)))
            {
                return Err(BrokerFault::BackendUnavailable);
            }
            Ok(now_ms)
        }
    }

    fn read_policy(path: &Path, owner_uid: u32) -> Result<DevelopmentPolicy, BrokerFault> {
        let parent = path.parent().ok_or(BrokerFault::Denied)?;
        let parent_md =
            fs::symlink_metadata(parent).map_err(|_| BrokerFault::BackendUnavailable)?;
        if !parent_md.is_dir() || parent_md.uid() != owner_uid || parent_md.mode() & 0o022 != 0 {
            return Err(BrokerFault::Denied);
        }
        let before = fs::symlink_metadata(path).map_err(|_| BrokerFault::BackendUnavailable)?;
        if !before.is_file()
            || before.uid() != owner_uid
            || before.nlink() != 1
            || before.mode() & 0o022 != 0
            || before.len() == 0
            || before.len() > MAX_POLICY_BYTES
        {
            return Err(BrokerFault::Denied);
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(path)
            .map_err(|_| BrokerFault::BackendUnavailable)?;
        let opened = file
            .metadata()
            .map_err(|_| BrokerFault::BackendUnavailable)?;
        if opened.dev() != before.dev()
            || opened.ino() != before.ino()
            || opened.uid() != owner_uid
            || opened.nlink() != 1
            || opened.mode() & 0o022 != 0
        {
            return Err(BrokerFault::Denied);
        }
        let mut bytes = Vec::with_capacity(opened.len() as usize);
        file.take(MAX_POLICY_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| BrokerFault::BackendUnavailable)?;
        if bytes.is_empty() || bytes.len() as u64 > MAX_POLICY_BYTES {
            return Err(BrokerFault::Denied);
        }
        serde_json::from_slice(&bytes).map_err(|_| BrokerFault::Denied)
    }

    fn validate_policy(policy: &DevelopmentPolicy) -> Result<(), BrokerFault> {
        if policy.format != 1
            || policy.classification != "development-only"
            || policy.qualification != "none"
            || policy.mode != "development-kernel-quic-status"
            || policy.revocation.mode != "development-test-fixture"
            || policy.endpoint_port == 0
            || policy.endpoint_ipv4.parse::<Ipv4Addr>().is_err()
            || policy.profile.is_empty()
            || policy.service_id.is_empty()
            || policy.trusted_peer_identity.is_empty()
            || policy.trusted_server_name.is_empty()
            || policy.trusted_server_name.len() > 255
            || !valid_digest(&policy.trusted_peer_pin_sha256)
            || policy.revocation.valid_until_ms <= policy.revocation.valid_from_ms
            || policy.revocation.revoked_peer_pins_sha256.len() > 128
            || policy
                .revocation
                .revoked_peer_pins_sha256
                .iter()
                .any(|pin| !valid_digest(pin))
        {
            return Err(BrokerFault::Denied);
        }
        Ok(())
    }

    fn valid_digest(value: &str) -> bool {
        value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
    }

    fn hex(value: &[u8]) -> String {
        value.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::kernel_quic_lease::{
            AuthenticatedHandshakeEvidence, AuthenticatedKernelQuicConnector,
            KernelQuicConnectionLease, KernelQuicRevocationAuthority,
        };
        use std::fs::File;
        use std::net::UdpSocket;
        use std::os::fd::OwnedFd;
        use std::time::Duration;

        fn source() -> DevelopmentKernelQuicStatusSource {
            let policy = DevelopmentPolicy {
                format: 1,
                classification: "development-only".into(),
                qualification: "none".into(),
                mode: "development-kernel-quic-status".into(),
                endpoint_ipv4: "192.0.2.1".into(),
                endpoint_port: 4444,
                profile: "org.ozma.indicators/1".into(),
                service_id: "status-peer-development".into(),
                trusted_peer_identity: "status-peer-development".into(),
                trusted_server_name: "server.test".into(),
                trusted_peer_pin_sha256: "a".repeat(64),
                revocation: DevelopmentRevocation {
                    mode: "development-test-fixture".into(),
                    valid_from_ms: 1,
                    valid_until_ms: 2,
                    revoked_peer_pins_sha256: Vec::new(),
                },
            };
            DevelopmentKernelQuicStatusSource {
                policy,
                connector: LibquicAuthenticatedKernelConnector::new(
                    DevelopmentFixtureRevocationAuthority {
                        path: PathBuf::from("unused-test-policy"),
                        owner_uid: 0,
                    },
                ),
                pending: None,
                last_clock_ms: 0,
                status_request_attempts: 0,
            }
        }

        fn binding(mapping_digest: &str) -> StatusBinding {
            StatusBinding {
                attachment_id: "session-1".into(),
                service_id: "status-peer-development".into(),
                caller_id: "app-1".into(),
                profile: "org.ozma.indicators/1".into(),
                required_capability: "org.ozma.status.read".into(),
                mapping_digest: mapping_digest.into(),
                trusted_peer_identity: "status-peer-development".into(),
                trusted_server_name: "server.test".into(),
                trusted_peer_pin_sha256: "a".repeat(64),
                now_ms: 1,
                max_revocation_age_ms: 5_000,
            }
        }

        fn app(instance: &str, session: &str) -> AppSessionContext {
            AppSessionContext {
                app_instance: instance.into(),
                session: session.into(),
                owner: format!("owner:{instance}"),
                artifact_sha256: None,
                settings: None,
            }
        }

        struct TestConnector(AuthenticatedHandshakeEvidence);

        impl AuthenticatedKernelQuicConnector for TestConnector {
            fn authenticate_socket(
                &mut self,
                _: libc::c_int,
                _: &StatusBinding,
            ) -> Result<AuthenticatedHandshakeEvidence, BrokerFault> {
                Ok(self.0.clone())
            }

            fn check_revocation(
                &mut self,
                _: &AuthenticatedHandshakeEvidence,
                _: &StatusBinding,
                now_ms: u64,
            ) -> Result<u64, BrokerFault> {
                Ok(now_ms)
            }
        }

        struct FreshAuthority;

        impl KernelQuicRevocationAuthority for FreshAuthority {
            fn checked_at_ms(
                &mut self,
                _: &[u8; 32],
                _: &StatusBinding,
                now_ms: u64,
            ) -> Result<u64, BrokerFault> {
                Ok(now_ms)
            }
        }

        #[test]
        fn mapping_digest_mismatch_is_denied_before_socket_use() {
            let source = source();
            assert_eq!(
                source.validate_binding(&binding(DEVELOPMENT_MAPPING_DIGEST)),
                Ok(())
            );
            assert_eq!(
                source.validate_binding(&binding(&"b".repeat(64))),
                Err(BrokerFault::Denied)
            );
        }

        #[test]
        fn composed_source_rejects_app_and_service_binding_replay_before_status_request() {
            let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
            peer.set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            let client = UdpSocket::bind("127.0.0.1:0").unwrap();
            client.connect(peer.local_addr().unwrap()).unwrap();

            let app_a = app("app-A", "session-A");
            let peer_spki_sha256 = [0x42; 32];
            let identity = format!(
                "spki-sha256:{}",
                peer_spki_sha256
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            );
            let pin = identity.strip_prefix("spki-sha256:").unwrap().to_owned();
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            let mut binding_a = binding(DEVELOPMENT_MAPPING_DIGEST);
            binding_a.attachment_id = app_a.session.clone();
            binding_a.service_id = "status-service-A".into();
            binding_a.caller_id = app_a.app_instance.clone();
            binding_a.trusted_peer_identity = identity.clone();
            binding_a.trusted_peer_pin_sha256 = pin.clone();
            binding_a.now_ms = now_ms;

            let evidence = AuthenticatedHandshakeEvidence::test_fixture(
                peer_spki_sha256,
                [0x24; 32],
                "TLS1.3",
                "ozma-status/1",
                "server.test",
            );
            let mut connector = TestConnector(evidence);
            let lease = KernelQuicConnectionLease::issue_from_connector(
                &client,
                &app_a,
                &binding_a,
                now_ms,
                &mut connector,
            )
            .unwrap();
            let token_a = lease
                .status_token(&client, &app_a, &binding_a, now_ms)
                .unwrap();
            let mut authority = FreshAuthority;
            let permit = authority
                .acquire_permit(&peer_spki_sha256, &binding_a, now_ms)
                .unwrap();

            let mut source = source();
            source.policy.service_id = binding_a.service_id.clone();
            source.policy.trusted_peer_identity = identity;
            source.policy.trusted_peer_pin_sha256 = pin;
            source.pending = Some(PendingStatusConnection {
                socket: QuicClientSocket {
                    file: File::from(OwnedFd::from(client)),
                    stream_id: 0,
                },
                lease,
                token: token_a.clone(),
                permit,
            });

            let app_b = app("app-B", "session-B");
            let mut binding_b = binding_a.clone();
            binding_b.attachment_id = app_b.session.clone();
            binding_b.caller_id = app_b.app_instance.clone();
            let pending = source.pending.as_ref().unwrap();
            assert_eq!(
                pending.lease.authorizes_status_read(
                    &pending.socket.file,
                    &app_b,
                    &binding_b,
                    now_ms,
                ),
                Err(BrokerFault::Denied),
                "the app A lease must reject app B independently"
            );
            assert_eq!(
                source.snapshot_for(&app_b, &binding_b, Some(&token_a)),
                Err(BrokerFault::Denied),
                "app B must not use app A's authenticated lease/token"
            );
            assert_eq!(source.status_request_attempts, 0);

            let mut changed_service = binding_a.clone();
            changed_service.service_id = "status-service-B".into();
            let pending = source.pending.as_ref().unwrap();
            assert_eq!(
                pending.lease.authorizes_status_read(
                    &pending.socket.file,
                    &app_a,
                    &changed_service,
                    now_ms,
                ),
                Err(BrokerFault::Denied),
                "the app A lease must reject a changed service binding independently"
            );
            assert_eq!(
                source.snapshot_for(&app_a, &changed_service, Some(&token_a)),
                Err(BrokerFault::Denied),
                "a changed service binding must fail before StatusRead"
            );
            assert_eq!(source.status_request_attempts, 0);

            let mut packet = [0_u8; 256];
            assert!(
                matches!(
                    peer.recv_from(&mut packet),
                    Err(error)
                        if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
                ),
                "no StatusRead datagram may reach the peer after either denial"
            );
        }
    }
}

#[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
pub use development::{DevelopmentKernelQuicStatusSource, DevelopmentKernelStatusPolicy};
