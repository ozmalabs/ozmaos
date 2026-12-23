//! Broker `StatusRead` service for forced kernel transport mode.
//!
//! The policy supplies an already authenticated kernel-channel token and the
//! exact request binding. This module checks that token before reading the
//! status provider, then serializes the selected snapshot through the forced
//! kernel selector. The token and its trust metadata are adapter inputs: this
//! service does not authenticate the carrier, establish a QUIC connection, or
//! qualify peer, pin, revocation, or kernel enforcement authorities.

use crate::broker::{BrokerFault, BrokerRequest, Operation, RequestHandler};
use crate::forced_kernel_status::{
    BackendToken, ForcedKernelFault, ForcedKernelStatusSelector, SessionEffects, StatusBinding,
};
use crate::status_broker::{StatusSnapshot, StatusSnapshotProvider};
use crate::status_profile::{DecodeError, IndicatorFlags};
use serde::Deserialize;
use serde_json::{json, Value};

const STATUS_READ_CAPABILITY: &str = "org.ozma.status.read";

/// Trusted host/session policy for forced-mode status requests.
///
/// `backend_token` must come from the selected forced-kernel adapter. Returning
/// `UserspaceQuic` is treated as unavailable; this service has no fallback.
/// Returned metadata is still only as trustworthy as the adapter that supplied
/// it, and is not independently authenticated here.
pub trait ForcedKernelStatusPolicy<C> {
    fn granted_capabilities(&self, context: &C) -> &[String];

    /// Derive a binding from trusted host state, not request-controlled fields.
    fn binding_for(
        &self,
        context: &C,
        requested_profile: &str,
    ) -> Result<StatusBinding, BrokerFault>;

    /// Return only the forced kernel route selected by host configuration.
    fn backend_token(&self, context: &C) -> Result<Option<BackendToken>, BrokerFault>;
}

/// Context-aware source for a forced-kernel status response. Unlike the
/// context-free status providers used by ordinary local reads, a kernel source
/// receives the authenticated app session and trusted binding for each call.
pub trait ForcedKernelStatusSource<C> {
    /// Authenticate and lease the source-owned connection before selector
    /// validation and before any status bytes are read.
    fn authorize_for_status_read(
        &mut self,
        _: &C,
        _: &StatusBinding,
    ) -> Result<Option<crate::kernel_quic_lease::KernelQuicStatusToken>, BrokerFault> {
        Ok(None)
    }

    fn snapshot_for(
        &mut self,
        context: &C,
        binding: &StatusBinding,
        token: Option<&crate::kernel_quic_lease::KernelQuicStatusToken>,
    ) -> Result<StatusSnapshot, BrokerFault>;

    /// Refresh the trusted binding clock after source I/O so payload age is
    /// measured against current source time, not the timestamp from request
    /// admission.
    fn refresh_binding_time(&mut self, _: &C, _: &mut StatusBinding) -> Result<(), BrokerFault> {
        Ok(())
    }

    /// Revalidate a source lease immediately before the selector records
    /// delivery. Implementations with live authority should recheck it here.
    fn confirm_status_delivery(
        &mut self,
        _: &C,
        _: &StatusBinding,
        _: Option<&crate::kernel_quic_lease::KernelQuicStatusToken>,
    ) -> Result<(), BrokerFault> {
        Ok(())
    }

    fn classification(&self) -> &'static str;
}

/// Compatibility adapter for model fixtures that intentionally use a fixed
/// snapshot. Runtime forced-kernel wiring should use a context-aware source.
pub struct FixedForcedKernelStatusSource<S>(S);

impl<S> FixedForcedKernelStatusSource<S> {
    pub fn new(provider: S) -> Self {
        Self(provider)
    }
}

impl<C, S: StatusSnapshotProvider> ForcedKernelStatusSource<C>
    for FixedForcedKernelStatusSource<S>
{
    fn snapshot_for(
        &mut self,
        _: &C,
        _: &StatusBinding,
        _: Option<&crate::kernel_quic_lease::KernelQuicStatusToken>,
    ) -> Result<StatusSnapshot, BrokerFault> {
        self.0.snapshot().cloned()
    }

    fn classification(&self) -> &'static str {
        self.0.classification()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusReadRequest {
    profile: String,
}

/// Forced-kernel-only broker handler for status-profile reads.
pub struct ForcedKernelStatusBrokerService<P, S> {
    policy: P,
    provider: S,
    selector: ForcedKernelStatusSelector,
    max_age_ms: u64,
}

impl<P, S> ForcedKernelStatusBrokerService<P, S> {
    pub fn with_source(policy: P, source: S, max_age_ms: u64) -> Result<Self, BrokerFault> {
        if max_age_ms == 0 {
            return Err(BrokerFault::InvalidRequest);
        }
        Ok(Self {
            policy,
            provider: source,
            selector: ForcedKernelStatusSelector::default(),
            max_age_ms,
        })
    }
}

impl<P, S> ForcedKernelStatusBrokerService<P, FixedForcedKernelStatusSource<S>>
where
    S: StatusSnapshotProvider,
{
    pub fn with_provider(policy: P, provider: S, max_age_ms: u64) -> Result<Self, BrokerFault> {
        Self::with_source(
            policy,
            FixedForcedKernelStatusSource::new(provider),
            max_age_ms,
        )
    }
}

impl<P, S> ForcedKernelStatusBrokerService<P, S> {
    pub fn provider_classification(&self) -> &'static str
    where
        S: ForcedKernelStatusSource<crate::app_session::AppSessionContext>,
    {
        self.provider.classification()
    }

    pub fn provider(&self) -> &S {
        &self.provider
    }

    pub fn effects(&self) -> &SessionEffects {
        self.selector.effects()
    }
}

impl<C, P: ForcedKernelStatusPolicy<C>, S: ForcedKernelStatusSource<C>> RequestHandler<C>
    for ForcedKernelStatusBrokerService<P, S>
{
    fn handle(&mut self, context: &C, request: &BrokerRequest) -> Result<Value, BrokerFault> {
        if request.operation != Operation::StatusRead {
            return Err(BrokerFault::Unsupported);
        }
        let body: StatusReadRequest = serde_json::from_value(request.payload.0.clone())
            .map_err(|_| BrokerFault::InvalidRequest)?;
        if !valid_profile(&body.profile)
            || !self
                .policy
                .granted_capabilities(context)
                .iter()
                .any(|grant| grant == STATUS_READ_CAPABILITY)
        {
            return Err(BrokerFault::Denied);
        }

        let mut binding = self.policy.binding_for(context, &body.profile)?;
        if binding.profile != body.profile || binding.required_capability != STATUS_READ_CAPABILITY
        {
            return Err(BrokerFault::Denied);
        }
        let backend_token = self.policy.backend_token(context)?;
        let lease_token = self.provider.authorize_for_status_read(context, &binding)?;
        // TLS and revocation checks can cross a millisecond boundary. Validate
        // the new token against a fresh trusted observation, never a timestamp
        // from before the provider issued it. Preserve the post-I/O check too.
        if lease_token.is_some() {
            self.provider.refresh_binding_time(context, &mut binding)?;
        }

        // Run the complete binding and backend check before touching the
        // provider. The selector's read effects remain unchanged until a
        // snapshot has passed its own validation.
        if let Some(lease_token) = lease_token.as_ref() {
            if backend_token.is_some() {
                return Err(BrokerFault::Denied);
            }
            self.selector
                .validate_lease_token(&binding, lease_token)
                .map_err(map_selector_fault)?;
        } else {
            self.selector
                .validate(&binding, backend_token.as_ref())
                .map_err(map_selector_fault)?;
        }

        let snapshot = self
            .provider
            .snapshot_for(context, &binding, lease_token.as_ref())?;
        self.provider.refresh_binding_time(context, &mut binding)?;
        if let Some(lease_token) = lease_token.as_ref() {
            self.selector
                .validate_lease_token(&binding, lease_token)
                .map_err(map_selector_fault)?;
        }
        let encoded = encode_status_snapshot(&snapshot, &binding, self.max_age_ms)?;
        self.provider
            .confirm_status_delivery(context, &binding, lease_token.as_ref())?;
        let delivered = if let Some(lease_token) = lease_token.as_ref() {
            self.selector
                .read_with_lease(&binding, lease_token, &encoded)
                .map_err(map_selector_fault)?
        } else {
            self.selector
                .read(&binding, backend_token.as_ref(), &encoded)
                .map_err(map_selector_fault)?
        };
        serde_json::from_slice(&delivered).map_err(|_| BrokerFault::Unavailable)
    }
}

fn encode_status_snapshot(
    snapshot: &StatusSnapshot,
    binding: &StatusBinding,
    max_age_ms: u64,
) -> Result<Vec<u8>, BrokerFault> {
    if snapshot.profile != binding.profile {
        return Err(BrokerFault::Denied);
    }
    if snapshot.generation == 0 || snapshot.sequence == 0 {
        return Err(BrokerFault::Unavailable);
    }
    if snapshot.captured_at_ms > binding.now_ms
        || binding.now_ms - snapshot.captured_at_ms > max_age_ms
    {
        return Err(BrokerFault::Unavailable);
    }
    let flags = IndicatorFlags::decode(&snapshot.flags_v1).map_err(map_decode_error)?;
    serde_json::to_vec(&json!({
        "profile": snapshot.profile,
        "generation": snapshot.generation,
        "sequence": snapshot.sequence,
        "captured_at_ms": snapshot.captured_at_ms,
        "flags": {
            "online": flags.online,
            "muted": flags.muted,
            "charging": flags.charging
        }
    }))
    .map_err(|_| BrokerFault::Unavailable)
}

fn map_selector_fault(fault: ForcedKernelFault) -> BrokerFault {
    match fault {
        ForcedKernelFault::BackendUnavailable => BrokerFault::BackendUnavailable,
        ForcedKernelFault::Denied => BrokerFault::Denied,
    }
}

fn map_decode_error(error: DecodeError) -> BrokerFault {
    match error {
        DecodeError::InvalidLength | DecodeError::ReservedBitsSet => BrokerFault::InvalidRequest,
    }
}

fn valid_profile(profile: &str) -> bool {
    !profile.is_empty()
        && profile.len() <= 128
        && profile
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._/-".contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forced_kernel_status::{
        AuthenticatedKernelChannelMetadata, BackendToken, StatusBinding,
    };
    use crate::status_broker::StatusSnapshot;
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};
    use std::cell::Cell;

    const PROFILE: &str = "org.ozma.indicators/1";
    const CAPABILITY: &str = "org.ozma.status.read";

    struct Policy {
        binding: StatusBinding,
        token: Option<BackendToken>,
    }

    impl ForcedKernelStatusPolicy<()> for Policy {
        fn granted_capabilities(&self, _: &()) -> &[String] {
            static GRANTS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
            GRANTS.get_or_init(|| vec![CAPABILITY.into()])
        }

        fn binding_for(&self, _: &(), _: &str) -> Result<StatusBinding, BrokerFault> {
            Ok(self.binding.clone())
        }

        fn backend_token(&self, _: &()) -> Result<Option<BackendToken>, BrokerFault> {
            Ok(self.token.clone())
        }
    }

    struct CountingProvider {
        calls: Cell<u64>,
        snapshot: StatusSnapshot,
    }

    impl StatusSnapshotProvider for CountingProvider {
        fn snapshot(&self) -> Result<&StatusSnapshot, BrokerFault> {
            self.calls.set(self.calls.get().saturating_add(1));
            Ok(&self.snapshot)
        }

        fn classification(&self) -> &'static str {
            "synthetic-test-provider"
        }
    }

    fn binding(key: &SigningKey) -> StatusBinding {
        StatusBinding {
            attachment_id: "attachment-1".into(),
            service_id: "status-service-1".into(),
            caller_id: "dashboard-1".into(),
            profile: PROFILE.into(),
            required_capability: CAPABILITY.into(),
            mapping_digest: "a".repeat(64),
            trusted_peer_identity: "peer-1".into(),
            trusted_server_name: "status.example.invalid".into(),
            trusted_peer_pin_sha256: hex(&Sha256::digest(key.verifying_key().as_bytes())),
            now_ms: 20_000,
            max_revocation_age_ms: 5_000,
        }
    }

    fn signed_kernel_token(binding: &StatusBinding, key: &SigningKey) -> BackendToken {
        let mut metadata = AuthenticatedKernelChannelMetadata {
            peer_identity: binding.trusted_peer_identity.clone(),
            tls_version: "TLS1.3".into(),
            alpn: "ozma-status/1".into(),
            server_name: binding.trusted_server_name.clone(),
            transport: "quic-bidirectional-stream".into(),
            peer_public_key: key.verifying_key().to_bytes(),
            channel_binding: "synthetic-channel-binding".into(),
            attachment_id: binding.attachment_id.clone(),
            service_id: binding.service_id.clone(),
            caller_id: binding.caller_id.clone(),
            profile: binding.profile.clone(),
            status_capability: binding.required_capability.clone(),
            mapping_digest: binding.mapping_digest.clone(),
            revocation_current: true,
            revocation_checked_at_ms: binding.now_ms - 500,
            ordered: true,
            reliable: true,
            bidirectional: true,
            signature: [0; 64],
        };
        metadata.signature = key.sign(&signing_message(&metadata)).to_bytes();
        BackendToken::KernelQuic(Some(Box::new(metadata)))
    }

    fn signing_message(metadata: &AuthenticatedKernelChannelMetadata) -> Vec<u8> {
        let mut message = b"OZMAOS-FORCED-KERNEL-CHANNEL\0v1\0".to_vec();
        for value in [
            metadata.peer_identity.as_bytes(),
            metadata.tls_version.as_bytes(),
            metadata.alpn.as_bytes(),
            metadata.server_name.as_bytes(),
            metadata.transport.as_bytes(),
            metadata.channel_binding.as_bytes(),
            metadata.attachment_id.as_bytes(),
            metadata.service_id.as_bytes(),
            metadata.caller_id.as_bytes(),
            metadata.profile.as_bytes(),
            metadata.status_capability.as_bytes(),
            metadata.mapping_digest.as_bytes(),
        ] {
            message.extend_from_slice(&(value.len() as u32).to_be_bytes());
            message.extend_from_slice(value);
        }
        message.extend_from_slice(&metadata.peer_public_key);
        message.push(u8::from(metadata.revocation_current));
        message.extend_from_slice(&metadata.revocation_checked_at_ms.to_be_bytes());
        message.push(u8::from(metadata.ordered));
        message.push(u8::from(metadata.reliable));
        message.push(u8::from(metadata.bidirectional));
        message
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn request() -> BrokerRequest {
        BrokerRequest {
            protocol_version: 1,
            request_id: "forced-status-test".into(),
            operation: Operation::StatusRead,
            payload: crate::broker::StrictJson(json!({ "profile": PROFILE })),
        }
    }

    fn provider() -> CountingProvider {
        CountingProvider {
            calls: Cell::new(0),
            snapshot: StatusSnapshot {
                profile: PROFILE.into(),
                generation: 7,
                sequence: 11,
                captured_at_ms: 19_900,
                flags_v1: vec![0x05],
            },
        }
    }

    #[test]
    fn missing_kernel_backend_is_typed_and_stops_before_provider_or_effects() {
        let key = SigningKey::from_bytes(&[31; 32]);
        let provider = provider();
        let mut service = ForcedKernelStatusBrokerService::with_provider(
            Policy {
                binding: binding(&key),
                token: None,
            },
            provider,
            5_000,
        )
        .unwrap();

        assert_eq!(
            service.handle(&(), &request()),
            Err(BrokerFault::BackendUnavailable)
        );
        assert_eq!(service.provider.0.calls.get(), 0);
        assert_eq!(service.effects(), &SessionEffects::default());
    }

    #[test]
    fn userspace_backend_is_unavailable_without_fallback_provider_call() {
        let key = SigningKey::from_bytes(&[32; 32]);
        let provider = provider();
        let mut service = ForcedKernelStatusBrokerService::with_provider(
            Policy {
                binding: binding(&key),
                token: Some(BackendToken::UserspaceQuic),
            },
            provider,
            5_000,
        )
        .unwrap();

        assert_eq!(
            service.handle(&(), &request()),
            Err(BrokerFault::BackendUnavailable)
        );
        assert_eq!(service.provider.0.calls.get(), 0);
        assert_eq!(service.effects(), &SessionEffects::default());
    }

    #[test]
    fn valid_synthetic_kernel_token_reads_and_delivers_status() {
        let key = SigningKey::from_bytes(&[33; 32]);
        let binding = binding(&key);
        let provider = provider();
        let mut service = ForcedKernelStatusBrokerService::with_provider(
            Policy {
                binding: binding.clone(),
                token: Some(signed_kernel_token(&binding, &key)),
            },
            provider,
            5_000,
        )
        .unwrap();

        let response = service.handle(&(), &request()).unwrap();
        assert_eq!(response["profile"], PROFILE);
        assert_eq!(response["generation"], 7);
        assert_eq!(response["sequence"], 11);
        assert_eq!(response["flags"]["online"], true);
        assert_eq!(response["flags"]["charging"], true);
        assert_eq!(service.provider.0.calls.get(), 1);
        assert_eq!(
            service.effects(),
            &SessionEffects {
                sessions_started: 1,
                status_payloads_delivered: 1,
            }
        );
    }
}
