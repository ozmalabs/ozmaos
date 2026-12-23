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
    const STATUS_MAPPING_DESCRIPTOR: &[u8] =
        include_bytes!("../../../sdk/c-abi/contracts/status-mapping-descriptor-v1.json");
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

    /// Append one QUIC stream receive event. The UAPI may report stream FIN as
    /// a zero length event after the final data event; accept that orderly EOF
    /// while still rejecting empty nonterminal reads, datagrams, and another
    /// stream's data.
    fn append_response_chunk(
        response: &mut Vec<u8>,
        buffer: &[u8],
        read: isize,
        received_stream_id: i64,
        expected_stream_id: i64,
        flags: u32,
    ) -> Result<bool, BrokerFault> {
        if read < 0 || received_stream_id != expected_stream_id || flags & MSG_QUIC_DATAGRAM != 0 {
            return Err(BrokerFault::BackendUnavailable);
        }
        if read == 0 {
            return if flags & MSG_QUIC_STREAM_FIN != 0 {
                Ok(true)
            } else {
                Err(BrokerFault::BackendUnavailable)
            };
        }

        let length = usize::try_from(read).map_err(|_| BrokerFault::BackendUnavailable)?;
        if length > buffer.len() || response.len().saturating_add(length) > MAX_RESPONSE_BYTES {
            return Err(BrokerFault::ResourceExhausted);
        }
        response.extend_from_slice(&buffer[..length]);
        Ok(flags & MSG_QUIC_STREAM_FIN != 0)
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
        #[serde(skip_serializing_if = "Option::is_none")]
        after: Option<(u64, u64)>,
    }

    pub struct DevelopmentKernelQuicStatusSource {
        policy: DevelopmentPolicy,
        mapping_ready: Option<crate::mapping_bootstrap_broker::MappingReadyRegistry>,
        connector: LibquicAuthenticatedKernelConnector<DevelopmentFixtureRevocationAuthority>,
        pending: Option<PendingStatusConnection>,
        last_clock_ms: u64,
        #[cfg(test)]
        status_request_attempts: u64,
    }

    impl DevelopmentKernelQuicStatusSource {
        pub fn with_mapping_ready_registry(
            mut self,
            registry: crate::mapping_bootstrap_broker::MappingReadyRegistry,
        ) -> Self {
            self.mapping_ready = Some(registry);
            self
        }

        /// Run the development dashboard push transaction on one authenticated
        /// QUIC connection and one bidirectional request stream.
        pub fn dashboard_push<F>(
            &mut self,
            app: &AppSessionContext,
            binding: &StatusBinding,
            initial_cursor: Option<(u64, u64)>,
            mut deliver: F,
        ) -> Result<(u64, u64), BrokerFault>
        where
            F: FnMut(&StatusSnapshot) -> Result<(), BrokerFault>,
        {
            let mut cursor = initial_cursor;
            // Only an expired lease may trigger a fresh connection. Resume
            // after the last successful callback; never repeat a delivery.
            let mut delivered = 0;
            'connect: for attempt in 0..3 {
                let token = self
                    .authorize_for_status_read(app, binding)?
                    .ok_or(BrokerFault::BackendUnavailable)?;
                let pending = self.pending.take().ok_or(BrokerFault::BackendUnavailable)?;
                let start = delivered;
                while delivered < 3 {
                    let mut current = binding.clone();
                    self.refresh_binding_time(app, &mut current)?;
                    self.validate_binding(&current)?;
                    if pending.lease.ensure_live_at(current.now_ms).is_err() {
                        continue 'connect;
                    }
                    token.authorizes_binding(&current, current.now_ms)?;
                    token.authorizes_socket(&pending.socket.file)?;
                    pending.lease.authorizes_status_read(
                        &pending.socket.file,
                        app,
                        &current,
                        current.now_ms,
                    )?;
                    pending.lease.ensure_live_at(current.now_ms)?;
                    pending.permit.validate(
                        &pending.lease.peer_spki_sha256(),
                        &current,
                        current.now_ms,
                    )?;
                    let snapshot = pending
                        .socket
                        .request_status_push(&current, delivered == start, cursor)
                        .inspect_err(|e| debug_stage("push_frame", e))?;
                    let after_io = Self::trusted_now_ms(&mut self.last_clock_ms, current.now_ms)?;
                    let mut checked = binding.clone();
                    checked.now_ms = after_io;
                    debug_snapshot_time(snapshot.captured_at_ms, after_io);
                    self.validate_binding(&checked)?;
                    if snapshot.captured_at_ms > after_io
                        || after_io - snapshot.captured_at_ms > 30_000
                    {
                        return Err(BrokerFault::Denied);
                    }
                    if attempt < 2 && pending.lease.ensure_live_at(after_io).is_err() {
                        debug_stage(
                            if delivered == 0 {
                                "push_first_expired"
                            } else {
                                "push_resume_expired"
                            },
                            &BrokerFault::BackendUnavailable,
                        );
                        continue 'connect;
                    }
                    pending
                        .lease
                        .authorizes_status_read(&pending.socket.file, app, &checked, after_io)
                        .inspect_err(|e| debug_stage("push_lease_after_io", e))?;
                    let revocation_at = self.connector.check_peer_revocation(
                        &pending.lease.peer_spki_sha256(),
                        &checked,
                        after_io,
                    )?;
                    if revocation_at > after_io
                        || after_io.saturating_sub(revocation_at) > checked.max_revocation_age_ms
                    {
                        return Err(BrokerFault::BackendUnavailable);
                    }
                    pending.permit.validate(
                        &pending.lease.peer_spki_sha256(),
                        &checked,
                        after_io,
                    )?;
                    if snapshot.profile != checked.profile
                        || snapshot.generation == 0
                        || snapshot.sequence == 0
                        || snapshot.flags_v1.len() != 1
                    {
                        return Err(BrokerFault::Denied);
                    }
                    crate::status_wire_model::FlagsV1::decode(snapshot.flags_v1[0])
                        .map_err(|_| BrokerFault::Denied)?;
                    let next = (snapshot.generation, snapshot.sequence);
                    if cursor.is_some_and(|old| next <= old) {
                        return Err(BrokerFault::Denied);
                    }
                    deliver(&snapshot)?;
                    cursor = Some(next);
                    delivered += 1;
                    let after_delivery = Self::trusted_now_ms(&mut self.last_clock_ms, after_io)?;
                    let mut final_binding = binding.clone();
                    final_binding.now_ms = after_delivery;
                    self.validate_binding(&final_binding)?;
                    pending.lease.ensure_live_at(after_delivery)?;
                    pending.lease.authorizes_status_read(
                        &pending.socket.file,
                        app,
                        &final_binding,
                        after_delivery,
                    )?;
                    let peer = pending.lease.peer_spki_sha256();
                    let checked_at = self
                        .connector
                        .check_peer_revocation(&peer, &final_binding, after_delivery)
                        .inspect_err(|e| debug_stage("push_revocation", e))?;
                    if checked_at > after_delivery
                        || after_delivery.saturating_sub(checked_at)
                            > final_binding.max_revocation_age_ms
                    {
                        return Err(BrokerFault::BackendUnavailable);
                    }
                    pending
                        .permit
                        .validate(&peer, &final_binding, after_delivery)?;
                }
                return cursor.ok_or(BrokerFault::BackendUnavailable);
            }
            Err(BrokerFault::BackendUnavailable)
        }
    }

    /// Development-only policy derived from the same root-owned file as the
    /// source. It binds the authenticated app session to the configured
    /// service and peer profile; production authority is intentionally absent.
    pub struct DevelopmentKernelStatusPolicy {
        policy: DevelopmentPolicy,
        mapping_ready: Option<crate::mapping_bootstrap_broker::MappingReadyRegistry>,
    }

    impl DevelopmentKernelStatusPolicy {
        pub fn load_root_owned(
            path: impl Into<PathBuf>,
            owner_uid: u32,
        ) -> Result<Self, BrokerFault> {
            let policy = read_policy(&path.into(), owner_uid)?;
            validate_policy(&policy)?;
            Ok(Self {
                policy,
                mapping_ready: None,
            })
        }

        pub fn with_mapping_ready_registry(
            mut self,
            registry: crate::mapping_bootstrap_broker::MappingReadyRegistry,
        ) -> Self {
            self.mapping_ready = Some(registry);
            self
        }

        pub fn service_id(&self) -> &str {
            &self.policy.service_id
        }

        pub fn profile(&self) -> &str {
            &self.policy.profile
        }

        pub fn from_source(source: &DevelopmentKernelQuicStatusSource) -> Self {
            Self {
                policy: source.policy.clone(),
                mapping_ready: None,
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
            let mapping_digest = if let Some(registry) = &self.mapping_ready {
                let descriptor = crate::mapping_bootstrap::ProfileKey::from_descriptor_octets(
                    STATUS_MAPPING_DESCRIPTOR,
                );
                let channel = crate::mapping_bootstrap::ChannelContext {
                    fresh: true,
                    authenticated: true,
                    ordered: true,
                    reliable: true,
                    bidirectional: true,
                    attachment: context.session.clone(),
                    service_instance: self.policy.service_id.clone(),
                    caller_scope: context.app_instance.clone(),
                };
                let binding = channel.binding_key().map_err(|_| BrokerFault::Denied)?;
                if self.policy.profile != "org.ozma.indicators/1"
                    || registry.ready_profile(binding)? != Some(descriptor)
                {
                    return Err(BrokerFault::Denied);
                }
                descriptor
                    .0
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect()
            } else {
                DEVELOPMENT_MAPPING_DIGEST.to_owned()
            };
            Ok(StatusBinding {
                attachment_id: context.session.clone(),
                service_id: self.policy.service_id.clone(),
                caller_id: context.app_instance.clone(),
                profile: requested_profile.to_owned(),
                required_capability: "org.ozma.status.read".to_owned(),
                mapping_digest,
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
                mapping_ready: None,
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
            let descriptor = crate::mapping_bootstrap::ProfileKey::from_descriptor_octets(
                STATUS_MAPPING_DESCRIPTOR,
            );
            let descriptor_digest = descriptor
                .0
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let mapping_is_ready = if binding.mapping_digest == DEVELOPMENT_MAPPING_DIGEST {
                self.mapping_ready.is_none()
            } else if binding.mapping_digest == descriptor_digest {
                let Some(registry) = &self.mapping_ready else {
                    return Err(BrokerFault::Denied);
                };
                let channel = crate::mapping_bootstrap::ChannelContext {
                    fresh: true,
                    authenticated: true,
                    ordered: true,
                    reliable: true,
                    bidirectional: true,
                    attachment: binding.attachment_id.clone(),
                    service_instance: binding.service_id.clone(),
                    caller_scope: binding.caller_id.clone(),
                };
                registry.ready_profile(channel.binding_key().map_err(|_| BrokerFault::Denied)?)?
                    == Some(descriptor)
            } else {
                false
            };
            if binding.profile != self.policy.profile
                || binding.service_id != self.policy.service_id
                || binding.trusted_peer_identity != self.policy.trusted_peer_identity
                || binding.trusted_server_name != self.policy.trusted_server_name
                || !mapping_is_ready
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
            let socket = QuicClientSocket::connect(endpoint, self.policy.endpoint_port)
                .inspect_err(|error| debug_stage("socket_connect", error))?;
            let lease = KernelQuicConnectionLease::issue_from_connector(
                &socket.file,
                app,
                &current_binding,
                || Self::trusted_now_ms(&mut self.last_clock_ms, now_ms),
                &mut self.connector,
            )
            .inspect_err(|error| debug_stage("authenticated_lease", error))?;
            let now_ms = Self::trusted_now_ms(&mut self.last_clock_ms, now_ms)?;
            current_binding.now_ms = now_ms;
            let token = lease.status_token(&socket.file, app, &current_binding, now_ms)?;
            let permit = self
                .connector
                .acquire_peer_permit(&lease.peer_spki_sha256(), &current_binding, now_ms)
                .inspect_err(|error| debug_stage("revocation_permit", error))?;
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
                .inspect_err(|error| debug_stage("status_request", error))?;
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
                    after: None,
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
                finished = append_response_chunk(
                    &mut response,
                    &buffer,
                    read,
                    stream_id,
                    self.stream_id,
                    flags,
                )
                .inspect_err(|error| debug_stage("status_response_stream", error))?;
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

        fn request_status_push(
            &self,
            binding: &StatusBinding,
            first: bool,
            after: Option<(u64, u64)>,
        ) -> Result<StatusSnapshot, BrokerFault> {
            let mut hash = Sha256::new();
            hash.update(b"OZMAOS-STATUS-PUSH\0v1\0");
            hash.update(binding.attachment_id.as_bytes());
            hash.update(binding.caller_id.as_bytes());
            let request_id = format!("{:x}", hash.finalize());
            if first {
                let request = serde_json::to_vec(&StatusRequest {
                    protocol_version: 1,
                    request_id: &request_id,
                    operation: "status_push",
                    payload: StatusRequestPayload {
                        after,
                        profile: &binding.profile,
                    },
                })
                .map_err(|_| BrokerFault::Unavailable)?;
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
                    debug_system_error("push_send");
                    return Err(BrokerFault::BackendUnavailable);
                }
            }
            let mut prefix = [0u8; 4];
            read_exact_quic(&self.file, self.stream_id, &mut prefix)?;
            let length = u32::from_be_bytes(prefix) as usize;
            if length == 0 || length > MAX_RESPONSE_BYTES {
                return Err(BrokerFault::ResourceExhausted);
            }
            let mut bytes = vec![0; length];
            read_exact_quic(&self.file, self.stream_id, &mut bytes)?;
            let response: StatusResponse =
                serde_json::from_slice(&bytes).map_err(|_| BrokerFault::InvalidRequest)?;
            let value = response.result;
            if response.protocol_version != 1
                || response.request_id != request_id
                || value.profile != binding.profile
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

    fn read_exact_quic(file: &File, expected: i64, out: &mut [u8]) -> Result<(), BrokerFault> {
        let mut done = 0;
        while done < out.len() {
            let mut sid = expected;
            let mut flags = 0;
            let n = unsafe {
                quic_recvmsg(
                    file.as_raw_fd(),
                    out[done..].as_mut_ptr().cast(),
                    out.len() - done,
                    &mut sid,
                    &mut flags,
                )
            };
            if n <= 0 || sid != expected || flags & MSG_QUIC_DATAGRAM != 0 {
                if n < 0 {
                    debug_system_error("push_recv");
                }
                return Err(BrokerFault::BackendUnavailable);
            }
            done += n as usize;
        }
        Ok(())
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
        use crate::broker::{BrokerRequest, Operation, RequestHandler, StrictJson};
        use crate::forced_kernel_status_broker::{
            ForcedKernelStatusBrokerService, ForcedKernelStatusSource,
        };
        use crate::kernel_quic_lease::{
            AuthenticatedHandshakeEvidence, AuthenticatedKernelQuicConnector,
            KernelQuicConnectionLease, KernelQuicRevocationAuthority,
        };
        use std::fs::File;
        use std::net::UdpSocket;
        use std::os::fd::OwnedFd;
        use std::time::Duration;

        #[test]
        fn status_response_accepts_fin_only_after_stream_data() {
            let mut response = Vec::new();
            assert_eq!(
                append_response_chunk(&mut response, b"{\"ok\":true}", 11, 0, 0, 0),
                Ok(false)
            );
            assert_eq!(
                append_response_chunk(&mut response, &[], 0, 0, 0, MSG_QUIC_STREAM_FIN),
                Ok(true)
            );
            assert_eq!(response, b"{\"ok\":true}");
        }

        #[test]
        fn status_response_rejects_empty_nonterminal_reads_and_wrong_streams() {
            let mut response = Vec::new();
            assert_eq!(
                append_response_chunk(&mut response, &[], 0, 0, 0, 0),
                Err(BrokerFault::BackendUnavailable)
            );
            assert_eq!(
                append_response_chunk(&mut response, b"x", 1, 4, 0, 0),
                Err(BrokerFault::BackendUnavailable)
            );
            assert_eq!(
                append_response_chunk(&mut response, b"x", 1, 0, 0, MSG_QUIC_DATAGRAM),
                Err(BrokerFault::BackendUnavailable)
            );
        }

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
                mapping_ready: None,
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
                session_log_limits: None,
            }
        }

        #[derive(Clone)]
        struct CountingSource(std::sync::Arc<std::sync::atomic::AtomicUsize>);

        impl ForcedKernelStatusSource<AppSessionContext> for CountingSource {
            fn authorize_for_status_read(
                &mut self,
                _: &AppSessionContext,
                _: &StatusBinding,
            ) -> Result<Option<crate::kernel_quic_lease::KernelQuicStatusToken>, BrokerFault>
            {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Err(BrokerFault::BackendUnavailable)
            }

            fn snapshot_for(
                &mut self,
                _: &AppSessionContext,
                _: &StatusBinding,
                _: Option<&crate::kernel_quic_lease::KernelQuicStatusToken>,
            ) -> Result<StatusSnapshot, BrokerFault> {
                Err(BrokerFault::BackendUnavailable)
            }

            fn classification(&self) -> &'static str {
                "counting-test-source"
            }
        }

        #[test]
        fn status_read_requires_ready_profile_for_same_session_service_and_caller() {
            let status_source = source();
            let ready = crate::mapping_bootstrap_broker::MappingReadyRegistry::default();
            let policy = DevelopmentKernelStatusPolicy::from_source(&status_source)
                .with_mapping_ready_registry(ready.clone());
            let mut service = ForcedKernelStatusBrokerService::with_source(
                policy,
                CountingSource(std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0))),
                300_000,
            )
            .unwrap();
            let attempts = service.provider().0.clone();
            let context = app("app-1", "session-1");
            let request = BrokerRequest {
                protocol_version: 1,
                request_id: "status-before-ready".into(),
                operation: Operation::StatusRead,
                payload: StrictJson(serde_json::json!({"profile":"org.ozma.indicators/1"})),
            };
            assert_eq!(
                service.handle(&context, &request),
                Err(BrokerFault::Denied),
                "StatusRead must fail closed before mapping READY"
            );
            assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 0);

            let binding = crate::mapping_bootstrap::ChannelContext {
                fresh: true,
                authenticated: true,
                ordered: true,
                reliable: true,
                bidirectional: true,
                attachment: context.session.clone(),
                service_instance: "status-peer-development".into(),
                caller_scope: context.app_instance.clone(),
            }
            .binding_key()
            .unwrap();
            let profile = crate::mapping_bootstrap::ProfileKey::from_descriptor_octets(
                STATUS_MAPPING_DESCRIPTOR,
            );
            ready.activate(binding, profile).unwrap();

            let after_ready = BrokerRequest {
                request_id: "status-after-ready".into(),
                ..request
            };
            assert_eq!(
                service.handle(&context, &after_ready),
                Err(BrokerFault::BackendUnavailable),
                "matching READY must allow the route to reach its selected source"
            );
            assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);

            let other_binding = crate::mapping_bootstrap::ChannelContext {
                caller_scope: "different-app-instance".into(),
                ..crate::mapping_bootstrap::ChannelContext {
                    fresh: true,
                    authenticated: true,
                    ordered: true,
                    reliable: true,
                    bidirectional: true,
                    attachment: context.session.clone(),
                    service_instance: "status-peer-development".into(),
                    caller_scope: context.app_instance.clone(),
                }
            }
            .binding_key()
            .unwrap();
            let other = app("different-app-instance", "session-1");
            ready.clear(binding).unwrap();
            ready.activate(other_binding, profile).unwrap();
            let other_request = BrokerRequest {
                request_id: "status-other-caller".into(),
                ..after_ready
            };
            assert_eq!(
                service.handle(&context, &other_request),
                Err(BrokerFault::Denied),
                "a different caller binding must not inherit READY"
            );
            assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
            drop(other);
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
            let profile = crate::mapping_bootstrap::ProfileKey::from_descriptor_octets(
                STATUS_MAPPING_DESCRIPTOR,
            );
            let mapped_digest = profile
                .0
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            assert_eq!(
                source.validate_binding(&binding(&mapped_digest)),
                Err(BrokerFault::Denied),
                "descriptor digest alone is not proof of READY"
            );

            let ready = crate::mapping_bootstrap_broker::MappingReadyRegistry::default();
            let source = source.with_mapping_ready_registry(ready.clone());
            let mapped_binding = binding(&mapped_digest);
            assert_eq!(
                source.validate_binding(&mapped_binding),
                Err(BrokerFault::Denied)
            );
            let session_binding = crate::mapping_bootstrap::ChannelContext {
                fresh: true,
                authenticated: true,
                ordered: true,
                reliable: true,
                bidirectional: true,
                attachment: mapped_binding.attachment_id.clone(),
                service_instance: mapped_binding.service_id.clone(),
                caller_scope: mapped_binding.caller_id.clone(),
            }
            .binding_key()
            .unwrap();
            ready.activate(session_binding, profile).unwrap();
            assert_eq!(source.validate_binding(&mapped_binding), Ok(()));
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
            assert!(KernelQuicConnectionLease::issue_from_connector(
                &client,
                &app_a,
                &binding_a,
                || Ok(now_ms - 1),
                &mut connector,
            )
            .is_err());
            let delayed = KernelQuicConnectionLease::issue_from_connector(
                &client,
                &app_a,
                &binding_a,
                || Ok(now_ms + 2000),
                &mut connector,
            )
            .unwrap();
            assert!(delayed.ensure_live_at(now_ms + 2999).is_ok());
            assert!(delayed.ensure_live_at(now_ms + 3000).is_err());
            let lease = KernelQuicConnectionLease::issue_from_connector(
                &client,
                &app_a,
                &binding_a,
                || Ok(now_ms),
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
