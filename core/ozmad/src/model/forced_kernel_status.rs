//! Forced-kernel status selection contract, exercised as a model only.
//!
//! The selector accepts only an already-authenticated kernel-channel token.
//! It has no userspace provider handle, so unavailable or unqualified kernel
//! transport cannot silently fall back. This module does not create or
//! authenticate a real channel.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
#[cfg(feature = "qemu-smoke")]
use serde_json::Value;
use sha2::{Digest, Sha256};

const MAX_CHANNEL_TRANSCRIPT_FIELD_BYTES: usize = 256;
const REQUIRED_TLS_VERSION: &str = "TLS1.3";
const REQUIRED_ALPN: &str = "ozma-status/1";
const REQUIRED_TRANSPORT: &str = "quic-bidirectional-stream";
const PROFILE_MAX_REVOCATION_AGE_MS: u64 = 5_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusBinding {
    pub attachment_id: String,
    pub service_id: String,
    pub caller_id: String,
    pub profile: String,
    pub required_capability: String,
    pub mapping_digest: String,
    pub trusted_peer_identity: String,
    pub trusted_server_name: String,
    pub trusted_peer_pin_sha256: String,
    pub now_ms: u64,
    pub max_revocation_age_ms: u64,
}

/// Metadata supplied by an authenticated channel adapter after peer and
/// revocation checks. The fields are still model inputs here; this crate does
/// not authenticate them or qualify the adapter that might produce them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedKernelChannelMetadata {
    pub peer_identity: String,
    pub tls_version: String,
    pub alpn: String,
    pub server_name: String,
    pub transport: String,
    pub peer_public_key: [u8; 32],
    pub channel_binding: String,
    pub attachment_id: String,
    pub service_id: String,
    pub caller_id: String,
    pub profile: String,
    pub status_capability: String,
    pub mapping_digest: String,
    pub revocation_current: bool,
    pub revocation_checked_at_ms: u64,
    pub ordered: bool,
    pub reliable: bool,
    pub bidirectional: bool,
    pub signature: [u8; 64],
}

impl AuthenticatedKernelChannelMetadata {
    fn fields_bounded(&self) -> bool {
        [
            self.peer_identity.as_str(),
            self.tls_version.as_str(),
            self.alpn.as_str(),
            self.server_name.as_str(),
            self.transport.as_str(),
            self.channel_binding.as_str(),
            self.attachment_id.as_str(),
            self.service_id.as_str(),
            self.caller_id.as_str(),
            self.profile.as_str(),
            self.status_capability.as_str(),
            self.mapping_digest.as_str(),
        ]
        .into_iter()
        .all(|value| !value.is_empty() && value.len() <= MAX_CHANNEL_TRANSCRIPT_FIELD_BYTES)
    }

    fn signing_message(&self) -> Vec<u8> {
        let mut message = b"OZMAOS-FORCED-KERNEL-CHANNEL\0v1\0".to_vec();
        for value in [
            self.peer_identity.as_bytes(),
            self.tls_version.as_bytes(),
            self.alpn.as_bytes(),
            self.server_name.as_bytes(),
            self.transport.as_bytes(),
            self.channel_binding.as_bytes(),
            self.attachment_id.as_bytes(),
            self.service_id.as_bytes(),
            self.caller_id.as_bytes(),
            self.profile.as_bytes(),
            self.status_capability.as_bytes(),
            self.mapping_digest.as_bytes(),
        ] {
            message.extend_from_slice(&(value.len() as u32).to_be_bytes());
            message.extend_from_slice(value);
        }
        message.extend_from_slice(&self.peer_public_key);
        message.push(u8::from(self.revocation_current));
        message.extend_from_slice(&self.revocation_checked_at_ms.to_be_bytes());
        message.push(u8::from(self.ordered));
        message.push(u8::from(self.reliable));
        message.push(u8::from(self.bidirectional));
        message
    }

    fn verifies_pin(&self, expected_pin: &str) -> bool {
        let computed_pin = hex(&Sha256::digest(self.peer_public_key));
        if !computed_pin.eq_ignore_ascii_case(expected_pin) {
            return false;
        }
        let Ok(key) = VerifyingKey::from_bytes(&self.peer_public_key) else {
            return false;
        };
        key.verify_strict(
            &self.signing_message(),
            &Signature::from_bytes(&self.signature),
        )
        .is_ok()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackendToken {
    KernelQuic(Option<Box<AuthenticatedKernelChannelMetadata>>),
    UserspaceQuic,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForcedKernelFault {
    BackendUnavailable,
    Denied,
}

#[cfg(feature = "qemu-smoke")]
struct QemuCountingStatusProvider {
    calls: std::rc::Rc<std::cell::Cell<u64>>,
    snapshot: crate::status_broker::StatusSnapshot,
}

#[cfg(feature = "qemu-smoke")]
impl QemuCountingStatusProvider {
    fn new(calls: std::rc::Rc<std::cell::Cell<u64>>) -> Self {
        Self {
            calls,
            snapshot: crate::status_broker::StatusSnapshot {
                profile: "org.ozma.indicators/1".into(),
                generation: 1,
                sequence: 1,
                captured_at_ms: 1,
                flags_v1: vec![0x05],
            },
        }
    }
}

#[cfg(feature = "qemu-smoke")]
impl crate::status_broker::StatusSnapshotProvider for QemuCountingStatusProvider {
    fn snapshot(
        &self,
    ) -> Result<&crate::status_broker::StatusSnapshot, crate::broker::BrokerFault> {
        self.calls.set(self.calls.get().saturating_add(1));
        Ok(&self.snapshot)
    }

    fn classification(&self) -> &'static str {
        "simulated-development"
    }
}

#[cfg(feature = "qemu-smoke")]
struct QemuForcedStatusPolicy;

#[cfg(feature = "qemu-smoke")]
impl
    crate::forced_kernel_status_broker::ForcedKernelStatusPolicy<
        crate::app_session::AppSessionContext,
    > for QemuForcedStatusPolicy
{
    fn granted_capabilities(&self, _: &crate::app_session::AppSessionContext) -> &[String] {
        static GRANTS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
        GRANTS.get_or_init(|| vec!["org.ozma.status.read".into()])
    }

    fn binding_for(
        &self,
        context: &crate::app_session::AppSessionContext,
        requested_profile: &str,
    ) -> Result<StatusBinding, crate::broker::BrokerFault> {
        if requested_profile != "org.ozma.indicators/1" {
            return Err(crate::broker::BrokerFault::Denied);
        }
        Ok(StatusBinding {
            attachment_id: context.session.clone(),
            service_id: "qemu-status-service".into(),
            caller_id: context.app_instance.clone(),
            profile: requested_profile.into(),
            required_capability: "org.ozma.status.read".into(),
            mapping_digest: "a".repeat(64),
            trusted_peer_identity: "status-peer".into(),
            trusted_server_name: "status.invalid".into(),
            trusted_peer_pin_sha256: "0".repeat(64),
            now_ms: 1,
            max_revocation_age_ms: PROFILE_MAX_REVOCATION_AGE_MS,
        })
    }

    fn backend_token(
        &self,
        _: &crate::app_session::AppSessionContext,
    ) -> Result<Option<BackendToken>, crate::broker::BrokerFault> {
        Ok(None)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionEffects {
    pub sessions_started: u64,
    pub status_payloads_delivered: u64,
}

#[derive(Default)]
pub struct ForcedKernelStatusSelector {
    effects: SessionEffects,
}

impl ForcedKernelStatusSelector {
    pub fn effects(&self) -> &SessionEffects {
        &self.effects
    }

    /// Validate forced-route selection without producing or touching a
    /// status payload. This lets broker adapters defer provider access until
    /// after transport eligibility is established.
    pub fn validate(
        &self,
        binding: &StatusBinding,
        token: Option<&BackendToken>,
    ) -> Result<(), ForcedKernelFault> {
        let metadata = match token {
            None | Some(BackendToken::UserspaceQuic) => {
                return Err(ForcedKernelFault::BackendUnavailable)
            }
            Some(BackendToken::KernelQuic(None)) => {
                return Err(ForcedKernelFault::BackendUnavailable)
            }
            Some(BackendToken::KernelQuic(Some(metadata))) => metadata.as_ref(),
        };

        if !metadata.fields_bounded()
            || binding.max_revocation_age_ms > PROFILE_MAX_REVOCATION_AGE_MS
            || metadata.peer_identity != binding.trusted_peer_identity
            || metadata.tls_version != REQUIRED_TLS_VERSION
            || metadata.alpn != REQUIRED_ALPN
            || metadata.server_name != binding.trusted_server_name
            || metadata.transport != REQUIRED_TRANSPORT
            || !metadata.verifies_pin(&binding.trusted_peer_pin_sha256)
            || metadata.channel_binding.is_empty()
            || metadata.attachment_id != binding.attachment_id
            || metadata.service_id != binding.service_id
            || metadata.caller_id != binding.caller_id
            || metadata.profile != binding.profile
            || metadata.status_capability != binding.required_capability
            || !metadata
                .mapping_digest
                .eq_ignore_ascii_case(&binding.mapping_digest)
            || !metadata.revocation_current
            || metadata.revocation_checked_at_ms > binding.now_ms
            || binding
                .now_ms
                .saturating_sub(metadata.revocation_checked_at_ms)
                > binding.max_revocation_age_ms
            || !metadata.ordered
            || !metadata.reliable
            || !metadata.bidirectional
        {
            return Err(ForcedKernelFault::Denied);
        }
        Ok(())
    }

    /// Validate a real connector lease token. The token type has private
    /// fields and can only be minted by checking an owned socket lease; this
    /// avoids converting X.509 evidence into the model's Ed25519 fixture.
    pub fn validate_lease_token(
        &self,
        binding: &StatusBinding,
        token: &crate::kernel_quic_lease::KernelQuicStatusToken,
    ) -> Result<(), ForcedKernelFault> {
        token
            .authorizes_binding(binding, binding.now_ms)
            .map_err(|_| ForcedKernelFault::BackendUnavailable)
    }

    /// Select the forced kernel route and deliver a status payload only after
    /// the channel token covers every request binding and transport property.
    ///
    /// Errors carry no payload. The only unavailable fault emitted by this
    /// forced path is the typed `backend_unavailable` condition. This method
    /// deliberately has no userspace fallback parameter or execution path.
    pub fn read(
        &mut self,
        binding: &StatusBinding,
        token: Option<&BackendToken>,
        status_payload: &[u8],
    ) -> Result<Vec<u8>, ForcedKernelFault> {
        self.validate(binding, token)?;

        self.effects.sessions_started = self.effects.sessions_started.saturating_add(1);
        self.effects.status_payloads_delivered =
            self.effects.status_payloads_delivered.saturating_add(1);
        Ok(status_payload.to_vec())
    }

    /// Deliver status from a source-owned QUIC connection after its opaque
    /// lease token has passed binding validation. The token is not the model's
    /// signed fixture metadata and cannot be constructed from request fields.
    pub fn read_with_lease(
        &mut self,
        binding: &StatusBinding,
        token: &crate::kernel_quic_lease::KernelQuicStatusToken,
        status_payload: &[u8],
    ) -> Result<Vec<u8>, ForcedKernelFault> {
        self.validate_lease_token(binding, token)?;
        self.effects.sessions_started = self.effects.sessions_started.saturating_add(1);
        self.effects.status_payloads_delivered =
            self.effects.status_payloads_delivered.saturating_add(1);
        Ok(status_payload.to_vec())
    }
}

/// Exercise the forced-route failure contract inside the provisional guest.
/// The signed metadata is synthetic and exists only in qemu-smoke builds.
#[cfg(all(feature = "qemu-smoke", target_os = "linux"))]
pub fn qemu_smoke_denial_probes() -> Result<(), &'static str> {
    use ed25519_dalek::{Signer, SigningKey};

    let key = SigningKey::from_bytes(&[42; 32]);
    let pin = hex(&Sha256::digest(key.verifying_key().as_bytes()));
    let binding = StatusBinding {
        attachment_id: "attachment-1".into(),
        service_id: "status-service-1".into(),
        caller_id: "dashboard-1".into(),
        profile: "org.ozma.indicators/1".into(),
        required_capability: "org.ozma.status.read".into(),
        mapping_digest: "a".repeat(64),
        trusted_peer_identity: "peer-1".into(),
        trusted_server_name: "status.example.invalid".into(),
        trusted_peer_pin_sha256: pin,
        now_ms: 20_000,
        max_revocation_age_ms: PROFILE_MAX_REVOCATION_AGE_MS,
    };

    let mut unavailable_selector = ForcedKernelStatusSelector::default();
    if unavailable_selector.read(&binding, None, &[0x05])
        != Err(ForcedKernelFault::BackendUnavailable)
        || unavailable_selector.effects() != &SessionEffects::default()
    {
        return Err("missing kernel backend did not fail empty before effects");
    }
    if unavailable_selector.read(&binding, Some(&BackendToken::UserspaceQuic), &[0x05])
        != Err(ForcedKernelFault::BackendUnavailable)
        || unavailable_selector.effects() != &SessionEffects::default()
    {
        return Err("forced route attempted userspace fallback");
    }

    let mut wrong_binding = AuthenticatedKernelChannelMetadata {
        peer_identity: binding.trusted_peer_identity.clone(),
        tls_version: REQUIRED_TLS_VERSION.into(),
        alpn: REQUIRED_ALPN.into(),
        server_name: binding.trusted_server_name.clone(),
        transport: REQUIRED_TRANSPORT.into(),
        peer_public_key: key.verifying_key().to_bytes(),
        channel_binding: "synthetic-test-channel".into(),
        attachment_id: binding.attachment_id.clone(),
        service_id: binding.service_id.clone(),
        caller_id: "wrong-dashboard".into(),
        profile: binding.profile.clone(),
        status_capability: binding.required_capability.clone(),
        mapping_digest: binding.mapping_digest.clone(),
        revocation_current: true,
        revocation_checked_at_ms: 19_500,
        ordered: true,
        reliable: true,
        bidirectional: true,
        signature: [0; 64],
    };
    wrong_binding.signature = key.sign(&wrong_binding.signing_message()).to_bytes();
    let mut wrong_binding_selector = ForcedKernelStatusSelector::default();
    if wrong_binding_selector.read(
        &binding,
        Some(&BackendToken::KernelQuic(Some(Box::new(wrong_binding)))),
        &[0x05],
    ) != Err(ForcedKernelFault::Denied)
        || wrong_binding_selector.effects() != &SessionEffects::default()
    {
        return Err("wrong forced-kernel caller binding did not fail empty before effects");
    }
    use crate::app_session::{AppSessionContext, SessionSettingsScope};
    use crate::broker::{PeerCredentials, RequestAuthorizer, RequestHandler};
    use crate::broker_services::{BrokerServices, ContextPolicy};
    use crate::private_settings::{ManifestSettingsLimits, PrivateSettingsStore};
    use crate::workload::{LocalWorkloadStore, WorkloadRequirements};
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    let state_dir = std::env::temp_dir().join(format!("ozma-2b-broker-{}", std::process::id()));
    std::fs::create_dir_all(&state_dir).map_err(|_| "create broker probe state directory")?;
    let mut workloads = LocalWorkloadStore::open(state_dir.join("workloads.json"))
        .map_err(|_| "open broker probe workload store")?;
    let mut settings = PrivateSettingsStore::open(state_dir.join("settings.json"))
        .map_err(|_| "open broker probe settings store")?;
    let limits = ManifestSettingsLimits {
        max_value_bytes: 4096,
        max_total_bytes: Some(16384),
    };
    let policy = ContextPolicy {
        workload_requirements: WorkloadRequirements::default(),
        policy_revision: 1,
        settings_limits: limits.clone(),
        settings_capability_granted: true,
        settings_instance_continuity: true,
    };
    let ctx = AppSessionContext {
        app_instance: "qemu-dashboard".into(),
        session: "qemu-session".into(),
        owner: "qemu-owner".into(),
        artifact_sha256: None,
        session_log_limits: None,
        settings: Some(SessionSettingsScope {
            app_id: "org.ozma.dashboard".into(),
            namespace: "org.ozma.dashboard.private".into(),
            limits,
            instance_continuity_authorized: true,
        }),
    };
    let provider_calls = std::rc::Rc::new(std::cell::Cell::new(0));
    let provider = QemuCountingStatusProvider::new(provider_calls.clone());
    let mut forced_status =
        crate::forced_kernel_status_broker::ForcedKernelStatusBrokerService::with_provider(
            QemuForcedStatusPolicy,
            provider,
            5_000,
        )
        .map_err(|_| "construct forced status service")?;
    let mut services = BrokerServices::new(&mut workloads, policy.clone(), &mut settings, policy)
        .with_status_handler(&mut forced_status);
    let request = crate::broker::BrokerRequest {
        protocol_version: 1,
        request_id: "forced-status-unavailable".into(),
        operation: crate::broker::Operation::StatusRead,
        payload: crate::broker::StrictJson(serde_json::json!({"profile":"org.ozma.indicators/1"})),
    };
    struct ProbeAuthorizer(AppSessionContext);
    impl RequestAuthorizer for ProbeAuthorizer {
        type Context = AppSessionContext;
        fn authorize(
            &mut self,
            _: PeerCredentials,
            request: &crate::broker::BrokerRequest,
        ) -> Result<Self::Context, crate::broker::BrokerFault> {
            if request.operation == crate::broker::Operation::StatusRead {
                Ok(self.0.clone())
            } else {
                Err(crate::broker::BrokerFault::Denied)
            }
        }
    }

    let (mut server, mut client) = UnixStream::pair().map_err(|_| "create broker probe stream")?;
    let body = serde_json::to_vec(&request).map_err(|_| "encode broker probe request")?;
    client
        .write_all(&(body.len() as u32).to_be_bytes())
        .and_then(|()| client.write_all(&body))
        .map_err(|_| "write broker probe request")?;
    let mut authorizer = ProbeAuthorizer(ctx.clone());
    crate::broker::serve_one(&mut server, &mut authorizer, &mut services)
        .map_err(|_| "serve broker probe request")?;
    let mut prefix = [0; 4];
    client
        .read_exact(&mut prefix)
        .map_err(|_| "read broker probe response length")?;
    let mut response_bytes = vec![0; u32::from_be_bytes(prefix) as usize];
    client
        .read_exact(&mut response_bytes)
        .map_err(|_| "read broker probe response")?;
    let response: Value =
        serde_json::from_slice(&response_bytes).map_err(|_| "decode broker probe response")?;
    drop(services);
    if response["result"]["Err"] != "backend_unavailable"
        || forced_status.effects() != &SessionEffects::default()
        || provider_calls.get() != 0
    {
        return Err("broker StatusRead did not fail typed and empty before provider/effects");
    }
    let encoded =
        serde_json::to_string(&response).map_err(|_| "broker response serialization failed")?;
    if !encoded.contains("backend_unavailable")
        || response.get("result").is_none()
        || response["result"].get("Ok").is_some()
    {
        return Err("broker StatusRead response was not typed or contained status payload");
    }
    // Exercise the runtime-context adapters used by the installed listener
    // path. The synthetic source deliberately has no kernel token, so the
    // forced handler must fail before consulting its snapshot provider.
    let runtime_policy =
        crate::broker_runtime::RuntimeForcedKernelStatusPolicy::new(QemuForcedStatusPolicy);
    let runtime_source = crate::broker_runtime::RuntimeForcedKernelStatusSource::new(
        crate::forced_kernel_status_broker::FixedForcedKernelStatusSource::new(
            QemuCountingStatusProvider::new(provider_calls.clone()),
        ),
    );
    let mut runtime_forced =
        crate::forced_kernel_status_broker::ForcedKernelStatusBrokerService::with_source(
            runtime_policy,
            runtime_source,
            5_000,
        )
        .map_err(|_| "construct runtime forced status service")?;
    if runtime_forced.handle(
        &crate::broker_runtime::RuntimeContext::App(Box::new(ctx)),
        &request,
    ) != Err(crate::broker::BrokerFault::BackendUnavailable)
        || provider_calls.get() != 0
    {
        return Err("runtime forced handler adapter did not fail closed before provider");
    }
    let _ = std::fs::remove_dir_all(state_dir);
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::Value;

    fn binding() -> StatusBinding {
        let key = test_peer_key();
        StatusBinding {
            attachment_id: "attachment-1".into(),
            service_id: "status-service-1".into(),
            caller_id: "dashboard-1".into(),
            profile: "org.ozma.indicators/1".into(),
            required_capability: "org.ozma.status.read".into(),
            mapping_digest: "a".repeat(64),
            trusted_peer_identity: "peer-1".into(),
            trusted_server_name: "status.example.invalid".into(),
            trusted_peer_pin_sha256: hex(&Sha256::digest(key.verifying_key().as_bytes())),
            now_ms: 20_000,
            max_revocation_age_ms: PROFILE_MAX_REVOCATION_AGE_MS,
        }
    }

    fn test_peer_key() -> SigningKey {
        SigningKey::from_bytes(&[42; 32])
    }

    fn channel() -> AuthenticatedKernelChannelMetadata {
        let binding = binding();
        let key = test_peer_key();
        let mut metadata = AuthenticatedKernelChannelMetadata {
            peer_identity: binding.trusted_peer_identity,
            tls_version: REQUIRED_TLS_VERSION.into(),
            alpn: REQUIRED_ALPN.into(),
            server_name: binding.trusted_server_name,
            transport: REQUIRED_TRANSPORT.into(),
            peer_public_key: key.verifying_key().to_bytes(),
            channel_binding: "test-channel-binding".into(),
            attachment_id: binding.attachment_id,
            service_id: binding.service_id,
            caller_id: binding.caller_id,
            profile: binding.profile,
            status_capability: binding.required_capability,
            mapping_digest: binding.mapping_digest,
            revocation_current: true,
            revocation_checked_at_ms: 19_500,
            ordered: true,
            reliable: true,
            bidirectional: true,
            signature: [0; 64],
        };
        metadata.signature = key.sign(&metadata.signing_message()).to_bytes();
        metadata
    }

    fn resign(metadata: &mut AuthenticatedKernelChannelMetadata) {
        metadata.signature = test_peer_key().sign(&metadata.signing_message()).to_bytes();
    }

    fn assert_no_effects(selector: &ForcedKernelStatusSelector) {
        assert_eq!(selector.effects(), &SessionEffects::default());
    }

    #[test]
    fn local_vector_pins_forced_backend_failure_and_no_fallback_contract() {
        let vector: Value = serde_json::from_str(include_str!(
            "../../../../docs/test-vectors/2b-forced-kernel-selection-v1.json"
        ))
        .unwrap();
        assert_eq!(
            vector["selection_policy"]["requested_backend"],
            "kernel_quic"
        );
        assert_eq!(
            vector["selection_policy"]["userspace_fallback"],
            "forbidden"
        );
        assert_eq!(
            vector["selection_policy"]["backend_unavailable_fault"],
            "backend_unavailable"
        );
        assert_eq!(vector["selection_policy"]["error_status_payload"], "zero");
        assert_eq!(
            vector["selection_policy"]["error_session_side_effects"],
            "zero"
        );
        assert_eq!(
            vector["selection_policy"]["max_channel_transcript_field_bytes"],
            MAX_CHANNEL_TRANSCRIPT_FIELD_BYTES
        );
        assert_eq!(
            vector["selection_policy"]["max_revocation_age_ms"],
            PROFILE_MAX_REVOCATION_AGE_MS
        );
    }

    #[test]
    fn local_trust_profile_pins_tls_and_stream_preconditions() {
        let profile: Value = serde_json::from_str(include_str!(
            "../../../../docs/test-vectors/2b-status-trust-profile-v1.json"
        ))
        .unwrap();
        assert_eq!(profile["classification"], "development-only");
        assert_eq!(profile["qualification"], "none");
        assert_eq!(profile["trust_policy"]["tls_version"], REQUIRED_TLS_VERSION);
        assert_eq!(profile["trust_policy"]["alpn"], REQUIRED_ALPN);
        assert_eq!(profile["trust_policy"]["transport"], REQUIRED_TRANSPORT);
        assert_eq!(
            profile["trust_policy"]["status_capability"],
            "org.ozma.status.read"
        );
        assert_eq!(profile["trust_policy"]["stale_revocation"], "deny");
        assert_eq!(
            profile["trust_policy"]["max_revocation_age_ms"],
            PROFILE_MAX_REVOCATION_AGE_MS
        );
        assert_eq!(profile["production_revocation_issuer"], "unresolved");
    }

    #[test]
    fn missing_kernel_backend_returns_typed_empty_failure_before_session_effects() {
        let mut selector = ForcedKernelStatusSelector::default();
        let result = selector.read(&binding(), None, &[0x05]);
        assert_eq!(result, Err(ForcedKernelFault::BackendUnavailable));
        assert_eq!(
            serde_json::to_value(ForcedKernelFault::BackendUnavailable).unwrap(),
            Value::String("backend_unavailable".into())
        );
        assert_no_effects(&selector);
    }

    #[test]
    fn forced_mode_never_selects_userspace_or_kernel_token_without_channel_metadata() {
        let mut selector = ForcedKernelStatusSelector::default();
        assert_eq!(
            selector.read(&binding(), Some(&BackendToken::UserspaceQuic), &[0x05]),
            Err(ForcedKernelFault::BackendUnavailable)
        );
        assert_eq!(
            selector.read(&binding(), Some(&BackendToken::KernelQuic(None)), &[0x05]),
            Err(ForcedKernelFault::BackendUnavailable)
        );
        assert_no_effects(&selector);
    }

    #[test]
    fn rejects_wrong_identity_binding_stale_revocation_and_channel_semantics_before_delivery() {
        let binding = binding();
        let cases = [
            {
                let mut value = channel();
                value.peer_identity = "wrong-peer".into();
                value
            },
            {
                let mut value = channel();
                value.caller_id = "other-dashboard".into();
                value
            },
            {
                let mut value = channel();
                value.revocation_current = false;
                resign(&mut value);
                value
            },
            {
                let mut value = channel();
                value.revocation_checked_at_ms = 10_000;
                resign(&mut value);
                value
            },
            {
                let mut value = channel();
                value.ordered = false;
                value
            },
            {
                let mut value = channel();
                value.tls_version = "TLS1.2".into();
                value
            },
            {
                let mut value = channel();
                value.alpn = "h3".into();
                value
            },
            {
                let mut value = channel();
                value.server_name = "other.example.invalid".into();
                value
            },
            {
                let mut value = channel();
                value.transport = "quic-datagram".into();
                value
            },
            {
                let mut value = channel();
                value.mapping_digest = "c".repeat(64);
                value
            },
            {
                let mut value = channel();
                value.status_capability = "org.ozma.status.write".into();
                value
            },
            {
                let mut value = channel();
                value.signature[0] ^= 0x01;
                value
            },
        ];
        for metadata in cases {
            let mut selector = ForcedKernelStatusSelector::default();
            assert_eq!(
                selector.read(
                    &binding,
                    Some(&BackendToken::KernelQuic(Some(Box::new(metadata)))),
                    &[0x05]
                ),
                Err(ForcedKernelFault::Denied)
            );
            assert_no_effects(&selector);
        }
    }

    #[test]
    fn rejects_wrong_peer_pin_and_tampered_signature_before_delivery() {
        let mut selector = ForcedKernelStatusSelector::default();
        let mut wrong_pin = binding();
        wrong_pin.trusted_peer_pin_sha256 = "0".repeat(64);
        assert_eq!(
            selector.read(
                &wrong_pin,
                Some(&BackendToken::KernelQuic(Some(Box::new(channel())))),
                &[0x05]
            ),
            Err(ForcedKernelFault::Denied)
        );
        assert_no_effects(&selector);
    }

    #[test]
    fn caller_cannot_weaken_pinned_revocation_freshness_limit() {
        let mut relaxed = binding();
        relaxed.max_revocation_age_ms = PROFILE_MAX_REVOCATION_AGE_MS + 1;
        let mut selector = ForcedKernelStatusSelector::default();
        assert_eq!(
            selector.read(
                &relaxed,
                Some(&BackendToken::KernelQuic(Some(Box::new(channel())))),
                &[0x05]
            ),
            Err(ForcedKernelFault::Denied)
        );
        assert_no_effects(&selector);
    }

    #[test]
    fn rejects_oversized_transcript_fields_before_signature_verification_or_effects() {
        let mut metadata = channel();
        metadata.channel_binding = "x".repeat(MAX_CHANNEL_TRANSCRIPT_FIELD_BYTES + 1);
        resign(&mut metadata);
        let mut selector = ForcedKernelStatusSelector::default();
        assert_eq!(
            selector.read(
                &binding(),
                Some(&BackendToken::KernelQuic(Some(Box::new(metadata)))),
                &[0x05]
            ),
            Err(ForcedKernelFault::Denied)
        );
        assert_no_effects(&selector);
    }

    #[test]
    fn authenticated_kernel_channel_metadata_is_required_before_payload_delivery() {
        let mut selector = ForcedKernelStatusSelector::default();
        let payload = [0x05];
        assert_eq!(
            selector.read(
                &binding(),
                Some(&BackendToken::KernelQuic(Some(Box::new(channel())))),
                &payload,
            ),
            Ok(payload.to_vec())
        );
        assert_eq!(
            selector.effects(),
            &SessionEffects {
                sessions_started: 1,
                status_payloads_delivered: 1,
            }
        );
    }
}
