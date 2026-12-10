//! Model-only join of mapping bootstrap, status authorization, and snapshots.
//!
//! This module proves that the local model does not accept or expose status
//! before an authorized mapping reaches READY. `ChannelContext` flags and
//! binding keys are supplied by a caller; this module does not authenticate a
//! carrier, establish peer identity, authorize a real broker request, or move
//! bytes over a transport.

use crate::boot_integrity::{AppraisedBoot, BootMode};
use crate::mapping_bootstrap::{
    BootstrapError, ChannelBindingKey, ChannelContext, Initiator, ProfileKey, Responder,
};
use crate::status_wire_model::{
    FlagsV1, IndicatorSnapshotModel, PacketResult, RejectReason, SnapshotPacket,
};

pub const STATUS_READ_CAPABILITY: &str = "org.ozma.status.read";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusGateError {
    AuthorizationDenied,
    ChannelBindingMismatch,
    ProfileNotOffered,
    ProfileMismatch,
    NotReady,
    Revoked,
    Closed,
    WrongRole,
    Bootstrap(BootstrapError),
    PacketRejected(RejectReason),
    BootAppraisalRejected,
}

/// Locally pinned boot identity required by the opt-in protected status view.
/// Values must come from the same authenticated Control/session context as the
/// status grant; this model does not authenticate that context itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedStatusBinding {
    pub subject_id: String,
    pub boot_id: String,
    pub authenticated_session_id: String,
    pub device_id: String,
    pub generation_id: String,
    pub artifact_sha256: String,
    pub measurement_digest: String,
    pub control_revision: String,
    pub transition_receipt_id: String,
    pub now_ms: u64,
}

/// Protected status facade: payload is accepted or exposed only while its
/// signed boot appraisal matches the caller-pinned active boot binding.
/// Synthetic `AppraisedBoot` evidence remains a model input, not hardware proof.
#[derive(Debug, Clone)]
pub struct AppraisedStatusSubscription {
    endpoint: StatusSubscriptionEndpoint,
    appraisal: AppraisedBoot,
    binding: ProtectedStatusBinding,
}

impl AppraisedStatusSubscription {
    pub fn new(
        endpoint: StatusSubscriptionEndpoint,
        appraisal: AppraisedBoot,
        binding: ProtectedStatusBinding,
    ) -> Result<Self, StatusGateError> {
        let result = Self {
            endpoint,
            appraisal,
            binding,
        };
        result.check_appraisal()?;
        Ok(result)
    }

    pub fn accept_snapshot(
        &mut self,
        packet: SnapshotPacket,
    ) -> Result<PacketResult, StatusGateError> {
        self.check_appraisal()?;
        self.endpoint.accept_snapshot(packet)
    }

    pub fn begin_generation(&mut self, packet: SnapshotPacket) -> Result<(), StatusGateError> {
        self.check_appraisal()?;
        self.endpoint.begin_generation(packet)
    }

    pub fn visible(&self) -> Result<FlagsV1, StatusGateError> {
        self.check_appraisal()?;
        self.endpoint.visible()
    }

    fn check_appraisal(&self) -> Result<(), StatusGateError> {
        let a = &self.appraisal;
        let b = &self.binding;
        if a.subject_id() != b.subject_id
            || a.boot_id() != b.boot_id
            || a.authenticated_session_id() != b.authenticated_session_id
            || a.device_id() != b.device_id
            || a.generation_id() != b.generation_id
            || a.artifact_sha256() != b.artifact_sha256
            || a.measurement_digest() != b.measurement_digest
            || a.control_revision() != b.control_revision
            || a.transition_receipt_id() != b.transition_receipt_id
            || a.mode() != BootMode::Protected
            || !a.revocation_current()
            || b.now_ms < a.observed_at_ms()
            || b.now_ms > a.valid_until_ms()
        {
            return Err(StatusGateError::BootAppraisalRejected);
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
enum BootstrapEndpoint {
    Initiator(Initiator),
    Responder(Responder),
}

impl BootstrapEndpoint {
    fn receive(&mut self, record: &[u8]) -> Result<Vec<u8>, BootstrapError> {
        match self {
            Self::Initiator(endpoint) => endpoint.receive(record),
            Self::Responder(endpoint) => endpoint.receive(record),
        }
    }

    fn ready_sent(&mut self) -> Result<(), StatusGateError> {
        match self {
            Self::Responder(endpoint) => endpoint.ready_sent().map_err(Into::into),
            Self::Initiator(_) => Err(StatusGateError::WrongRole),
        }
    }

    fn payload_ready(&self) -> bool {
        match self {
            Self::Initiator(endpoint) => endpoint.payload_ready(),
            Self::Responder(endpoint) => endpoint.payload_ready(),
        }
    }

    fn selected_profile(&self) -> Option<ProfileKey> {
        match self {
            Self::Initiator(endpoint) => endpoint.selected_profile(),
            Self::Responder(endpoint) => endpoint.selected_profile(),
        }
    }

    fn close(&mut self) {
        match self {
            Self::Initiator(endpoint) => endpoint.close(),
            Self::Responder(endpoint) => endpoint.close(),
        }
    }
}

/// One endpoint in a status subscription model. Construction requires an
/// explicit status-read grant and equal local/peer channel binding keys.
#[derive(Debug, Clone)]
pub struct StatusSubscriptionEndpoint {
    mapping: BootstrapEndpoint,
    expected_profile: ProfileKey,
    binding: ChannelBindingKey,
    authorized: bool,
    closed: bool,
    snapshot: Option<IndicatorSnapshotModel>,
}

impl StatusSubscriptionEndpoint {
    /// Start the initiating side. The offer must include the exact profile
    /// whose bytes this status subscription is allowed to carry.
    pub fn start(
        context: ChannelContext,
        peer_binding: ChannelBindingKey,
        expected_profile: ProfileKey,
        offer: Vec<ProfileKey>,
        admitted: impl IntoIterator<Item = ProfileKey>,
        status_read_granted: bool,
    ) -> Result<(Self, Vec<u8>), StatusGateError> {
        let binding = validate_context(&context, peer_binding, status_read_granted)?;
        if !offer.contains(&expected_profile) {
            return Err(StatusGateError::ProfileNotOffered);
        }
        let (initiator, offer_record) = Initiator::start(context, offer, admitted)?;
        Ok((
            Self {
                mapping: BootstrapEndpoint::Initiator(initiator),
                expected_profile,
                binding,
                authorized: true,
                closed: false,
                snapshot: None,
            },
            offer_record,
        ))
    }

    /// Create the responding side with its currently admitted status profile.
    pub fn respond(
        context: ChannelContext,
        peer_binding: ChannelBindingKey,
        expected_profile: ProfileKey,
        admitted: impl IntoIterator<Item = ProfileKey>,
        status_read_granted: bool,
    ) -> Result<Self, StatusGateError> {
        let binding = validate_context(&context, peer_binding, status_read_granted)?;
        let admitted: Vec<_> = admitted.into_iter().collect();
        if !admitted.contains(&expected_profile) {
            return Err(StatusGateError::ProfileNotOffered);
        }
        let responder = Responder::new(context, admitted)?;
        Ok(Self {
            mapping: BootstrapEndpoint::Responder(responder),
            expected_profile,
            binding,
            authorized: true,
            closed: false,
            snapshot: None,
        })
    }

    /// Consume or produce the next mapping-bootstrap record. If negotiation
    /// selects a different descriptor, the model closes before returning a
    /// record that could continue that mismatched session.
    pub fn receive_control(&mut self, record: &[u8]) -> Result<Vec<u8>, StatusGateError> {
        self.ensure_not_closed()?;
        let response = match self.mapping.receive(record) {
            Ok(response) => response,
            Err(error) => {
                self.close();
                return Err(error.into());
            }
        };
        if let Some(selected) = self.mapping.selected_profile() {
            if selected != self.expected_profile {
                self.close();
                return Err(StatusGateError::ProfileMismatch);
            }
        }
        Ok(response)
    }

    /// The responder calls this only after the complete READY record has been
    /// written. The initiator becomes ready when it receives READY.
    pub fn ready_sent(&mut self) -> Result<(), StatusGateError> {
        self.ensure_not_closed()?;
        self.mapping.ready_sent()?;
        self.ensure_selected_profile()
    }

    pub fn payload_ready(&self) -> bool {
        self.authorized
            && !self.closed
            && self.mapping.payload_ready()
            && self.mapping.selected_profile() == Some(self.expected_profile)
    }

    /// Establish the initial full snapshot or receive an ordinary packet.
    /// Ordinary packets cannot start a new generation; use
    /// `begin_generation` with the contract's full-snapshot event.
    pub fn accept_snapshot(
        &mut self,
        packet: SnapshotPacket,
    ) -> Result<PacketResult, StatusGateError> {
        self.ensure_payload_ready()?;
        match self.snapshot.as_mut() {
            None => {
                self.snapshot = Some(
                    IndicatorSnapshotModel::from_full_snapshot(packet)
                        .map_err(StatusGateError::PacketRejected)?,
                );
                let visible = self
                    .snapshot
                    .as_ref()
                    .expect("snapshot was installed")
                    .visible();
                Ok(PacketResult::Accepted(visible))
            }
            Some(snapshot) => match snapshot.receive(packet) {
                rejected @ PacketResult::Rejected(_) => Err(match rejected {
                    PacketResult::Rejected(reason) => StatusGateError::PacketRejected(reason),
                    _ => unreachable!(),
                }),
                result => Ok(result),
            },
        }
    }

    /// Begin a newer generation only from an explicit full snapshot event.
    /// The caller still owns transport framing and delivery.
    pub fn begin_generation(&mut self, packet: SnapshotPacket) -> Result<(), StatusGateError> {
        self.ensure_payload_ready()?;
        self.snapshot
            .as_mut()
            .ok_or(StatusGateError::NotReady)?
            .begin_generation(packet)
            .map_err(StatusGateError::PacketRejected)
    }

    pub fn visible(&self) -> Result<FlagsV1, StatusGateError> {
        self.ensure_payload_ready()?;
        self.snapshot
            .as_ref()
            .map(IndicatorSnapshotModel::visible)
            .ok_or(StatusGateError::NotReady)
    }

    /// Revoke authorization and retire the mapping and cached status state.
    pub fn revoke(&mut self) {
        self.authorized = false;
        self.close();
    }

    pub fn close(&mut self) {
        self.closed = true;
        self.snapshot = None;
        self.mapping.close();
    }

    pub fn channel_binding(&self) -> ChannelBindingKey {
        self.binding
    }

    fn ensure_not_closed(&self) -> Result<(), StatusGateError> {
        if !self.authorized {
            return Err(StatusGateError::Revoked);
        }
        if self.closed {
            return Err(StatusGateError::Closed);
        }
        Ok(())
    }

    fn ensure_selected_profile(&mut self) -> Result<(), StatusGateError> {
        if self.mapping.selected_profile() != Some(self.expected_profile) {
            self.close();
            return Err(StatusGateError::ProfileMismatch);
        }
        Ok(())
    }

    fn ensure_payload_ready(&self) -> Result<(), StatusGateError> {
        self.ensure_not_closed()?;
        if !self.payload_ready() {
            return Err(StatusGateError::NotReady);
        }
        Ok(())
    }
}

fn validate_context(
    context: &ChannelContext,
    peer_binding: ChannelBindingKey,
    status_read_granted: bool,
) -> Result<ChannelBindingKey, StatusGateError> {
    if !status_read_granted {
        return Err(StatusGateError::AuthorizationDenied);
    }
    let local_binding = context.binding_key()?;
    if local_binding != peer_binding {
        return Err(StatusGateError::ChannelBindingMismatch);
    }
    Ok(local_binding)
}

impl From<BootstrapError> for StatusGateError {
    fn from(error: BootstrapError) -> Self {
        Self::Bootstrap(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot_integrity::{AppraisalRequest, BootEvidence};
    use crate::status_profile::IndicatorFlags;
    use ed25519_dalek::{Signer, SigningKey};

    fn context() -> ChannelContext {
        ChannelContext {
            fresh: true,
            authenticated: true,
            ordered: true,
            reliable: true,
            bidirectional: true,
            attachment: "status-attachment".into(),
            service_instance: "dashboard-status".into(),
            caller_scope: "dashboard-instance-4".into(),
        }
    }

    fn profile(byte: u8) -> ProfileKey {
        ProfileKey([byte; 32])
    }

    fn endpoints() -> (
        StatusSubscriptionEndpoint,
        StatusSubscriptionEndpoint,
        Vec<u8>,
    ) {
        let context = context();
        let binding = context.binding_key().unwrap();
        let selected = profile(0x22);
        let other = profile(0x11);
        let (client, offer) = StatusSubscriptionEndpoint::start(
            context.clone(),
            binding,
            selected,
            vec![other, selected],
            [other, selected],
            true,
        )
        .unwrap();
        let server =
            StatusSubscriptionEndpoint::respond(context, binding, selected, [selected], true)
                .unwrap();
        (client, server, offer)
    }

    fn appraisal_fixture() -> (AppraisedBoot, ProtectedStatusBinding) {
        appraisal_fixture_with(BootMode::Protected, true).unwrap()
    }

    fn appraisal_fixture_with(
        mode: BootMode,
        revocation_current: bool,
    ) -> Result<(AppraisedBoot, ProtectedStatusBinding), crate::boot_integrity::AppraisalError>
    {
        let key = SigningKey::from_bytes(&[31; 32]);
        let mut evidence = BootEvidence {
            version: 1,
            subject_id: "node-1".into(),
            boot_id: "boot-7".into(),
            authenticated_session_id: "session-1".into(),
            device_id: "device-1".into(),
            observed_at_ms: 10_000,
            valid_until_ms: 20_000,
            revocation_checked_at_ms: 9_500,
            revocation_current,
            generation_id: "gen-A".into(),
            artifact_sha256: "a".repeat(64),
            measurement_digest: "b".repeat(64),
            mode,
            control_revision: "control-3".into(),
            transition_receipt_id: "transition-8".into(),
            signature_hex: String::new(),
        };
        evidence.signature_hex = key
            .sign(&evidence.signing_message().unwrap())
            .to_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let binding = ProtectedStatusBinding {
            subject_id: "node-1".into(),
            boot_id: "boot-7".into(),
            authenticated_session_id: "session-1".into(),
            device_id: "device-1".into(),
            generation_id: "gen-A".into(),
            artifact_sha256: "a".repeat(64),
            measurement_digest: "b".repeat(64),
            control_revision: "control-3".into(),
            transition_receipt_id: "transition-8".into(),
            now_ms: 11_000,
        };
        let request = AppraisalRequest {
            now_ms: binding.now_ms,
            max_observation_age_ms: 5_000,
            max_revocation_age_ms: 3_000,
            subject_id: binding.subject_id.clone(),
            boot_id: binding.boot_id.clone(),
            authenticated_session_id: binding.authenticated_session_id.clone(),
            device_id: binding.device_id.clone(),
            generation_id: binding.generation_id.clone(),
            artifact_sha256: binding.artifact_sha256.clone(),
            measurement_digest: binding.measurement_digest.clone(),
            control_revision: binding.control_revision.clone(),
            transition_receipt_id: binding.transition_receipt_id.clone(),
        };
        Ok((
            evidence.appraise(key.verifying_key().as_bytes(), &request)?,
            binding,
        ))
    }

    fn activate(
        client: &mut StatusSubscriptionEndpoint,
        server: &mut StatusSubscriptionEndpoint,
        offer: Vec<u8>,
    ) {
        let select = server.receive_control(&offer).unwrap();
        let confirm = client.receive_control(&select).unwrap();
        let ready = server.receive_control(&confirm).unwrap();
        server.ready_sent().unwrap();
        assert!(server.payload_ready());
        assert!(!client.payload_ready());
        assert!(client.receive_control(&ready).unwrap().is_empty());
        assert!(client.payload_ready());
    }

    /// Test-only carrier that relays exact control records between model
    /// endpoints. It supplies no authenticated channel or transport evidence.
    struct SyntheticCarrier;

    impl SyntheticCarrier {
        fn relay(
            receiver: &mut StatusSubscriptionEndpoint,
            record: &[u8],
        ) -> Result<Vec<u8>, StatusGateError> {
            receiver.receive_control(record)
        }
    }

    #[test]
    fn synthetic_carrier_pinned_status_flow_rejects_wrong_peer_profile_and_replay() {
        let (mut client, mut server, offer) = endpoints();
        let select = SyntheticCarrier::relay(&mut server, &offer).unwrap();
        let confirm = SyntheticCarrier::relay(&mut client, &select).unwrap();
        let ready = SyntheticCarrier::relay(&mut server, &confirm).unwrap();
        server.ready_sent().unwrap();
        assert!(SyntheticCarrier::relay(&mut client, &ready)
            .unwrap()
            .is_empty());
        assert!(client.payload_ready());
        assert_eq!(client.mapping.selected_profile(), Some(profile(0x22)));

        let payload = IndicatorFlags {
            online: true,
            muted: false,
            charging: true,
        }
        .encode();
        assert_eq!(payload, 0x05);
        let packet = SnapshotPacket {
            generation: 1,
            sequence: 2,
            payload,
        };
        assert!(matches!(
            client.accept_snapshot(packet),
            Ok(PacketResult::Accepted(_))
        ));
        assert_eq!(
            IndicatorFlags::decode(&[client.visible().unwrap().encode()]),
            Ok(IndicatorFlags {
                online: true,
                muted: false,
                charging: true,
            })
        );
        assert_eq!(
            client.accept_snapshot(SnapshotPacket {
                generation: 1,
                sequence: 1,
                payload: 0x05,
            }),
            Err(StatusGateError::PacketRejected(RejectReason::StaleSequence))
        );

        let context = context();
        let wrong_peer = ChannelBindingKey([0x99; 32]);
        assert_eq!(
            StatusSubscriptionEndpoint::start(
                context.clone(),
                wrong_peer,
                profile(0x22),
                vec![profile(0x22)],
                [profile(0x22)],
                true,
            )
            .unwrap_err(),
            StatusGateError::ChannelBindingMismatch
        );

        let binding = context.binding_key().unwrap();
        let (mut wrong_client, offer) = StatusSubscriptionEndpoint::start(
            context.clone(),
            binding,
            profile(0x22),
            vec![profile(0x11), profile(0x22)],
            [profile(0x11), profile(0x22)],
            true,
        )
        .unwrap();
        let mut wrong_profile = StatusSubscriptionEndpoint::respond(
            context,
            binding,
            profile(0x11),
            [profile(0x11), profile(0x22)],
            true,
        )
        .unwrap();
        let select = SyntheticCarrier::relay(&mut wrong_profile, &offer).unwrap();
        assert_eq!(
            SyntheticCarrier::relay(&mut wrong_client, &select),
            Err(StatusGateError::ProfileMismatch)
        );
    }

    #[test]
    fn neither_endpoint_accepts_or_exposes_payload_before_ready() {
        let (mut client, mut server, offer) = endpoints();
        let packet = SnapshotPacket {
            generation: 1,
            sequence: 1,
            payload: 0x05,
        };
        assert_eq!(
            client.accept_snapshot(packet),
            Err(StatusGateError::NotReady)
        );
        assert_eq!(client.visible(), Err(StatusGateError::NotReady));
        assert_eq!(
            server.accept_snapshot(packet),
            Err(StatusGateError::NotReady)
        );
        assert_eq!(server.visible(), Err(StatusGateError::NotReady));

        activate(&mut client, &mut server, offer);
        assert_eq!(
            server.accept_snapshot(packet),
            Ok(PacketResult::Accepted(FlagsV1 {
                online: true,
                muted: false,
                charging: true,
            }))
        );
        assert_eq!(
            client.accept_snapshot(packet),
            Ok(PacketResult::Accepted(FlagsV1 {
                online: true,
                muted: false,
                charging: true,
            }))
        );
    }

    #[test]
    fn protected_status_requires_matching_current_protected_boot_appraisal() {
        let (mut client, mut server, offer) = endpoints();
        activate(&mut client, &mut server, offer);
        let (appraisal, binding) = appraisal_fixture();
        let mut protected =
            AppraisedStatusSubscription::new(client, appraisal.clone(), binding.clone()).unwrap();
        assert!(matches!(
            protected.accept_snapshot(SnapshotPacket {
                generation: 1,
                sequence: 1,
                payload: 5
            }),
            Ok(PacketResult::Accepted(_))
        ));
        assert!(protected.visible().is_ok());

        let mut wrong_binding = binding;
        wrong_binding.generation_id = "old-generation".into();
        assert_eq!(
            AppraisedStatusSubscription::new(protected.endpoint.clone(), appraisal, wrong_binding)
                .err(),
            Some(StatusGateError::BootAppraisalRejected)
        );
    }

    #[test]
    fn protected_status_rejects_expired_or_non_protected_appraisal() {
        let (mut client, mut server, offer) = endpoints();
        activate(&mut client, &mut server, offer);
        let (appraisal, mut binding) = appraisal_fixture();

        // The appraisal's validity interval is inclusive at its declared end.
        binding.now_ms = appraisal.valid_until_ms();
        assert!(AppraisedStatusSubscription::new(
            client.clone(),
            appraisal.clone(),
            binding.clone()
        )
        .is_ok());
        binding.now_ms += 1;
        assert_eq!(
            AppraisedStatusSubscription::new(client.clone(), appraisal, binding).err(),
            Some(StatusGateError::BootAppraisalRejected)
        );

        let (flexible, binding) = appraisal_fixture_with(BootMode::Flexible, true).unwrap();
        assert_eq!(
            AppraisedStatusSubscription::new(client.clone(), flexible, binding).err(),
            Some(StatusGateError::BootAppraisalRejected)
        );
        assert_eq!(
            appraisal_fixture_with(BootMode::Protected, false).err(),
            Some(crate::boot_integrity::AppraisalError::Revoked)
        );
    }

    #[test]
    fn denied_or_mismatched_subscription_never_starts_bootstrap() {
        let context = context();
        let binding = context.binding_key().unwrap();
        assert_eq!(
            StatusSubscriptionEndpoint::start(
                context.clone(),
                binding,
                profile(0x22),
                vec![profile(0x22)],
                [profile(0x22)],
                false,
            )
            .unwrap_err(),
            StatusGateError::AuthorizationDenied
        );
        assert_eq!(
            StatusSubscriptionEndpoint::start(
                context.clone(),
                ChannelBindingKey([0xff; 32]),
                profile(0x22),
                vec![profile(0x22)],
                [profile(0x22)],
                true,
            )
            .unwrap_err(),
            StatusGateError::ChannelBindingMismatch
        );
        assert_eq!(
            StatusSubscriptionEndpoint::start(
                context,
                binding,
                profile(0x22),
                vec![profile(0x11)],
                [profile(0x11)],
                true,
            )
            .unwrap_err(),
            StatusGateError::ProfileNotOffered
        );
    }

    #[test]
    fn profile_mismatch_closes_before_confirm_or_status_delivery() {
        let context = context();
        let binding = context.binding_key().unwrap();
        let expected = profile(0x22);
        let other = profile(0x11);
        let (mut client, offer) = StatusSubscriptionEndpoint::start(
            context.clone(),
            binding,
            expected,
            vec![other, expected],
            [other, expected],
            true,
        )
        .unwrap();
        let mut server =
            StatusSubscriptionEndpoint::respond(context, binding, other, [other, expected], true)
                .unwrap();
        let select = server.receive_control(&offer).unwrap();
        assert_eq!(
            client.receive_control(&select),
            Err(StatusGateError::ProfileMismatch)
        );
        assert!(!client.payload_ready());
        assert_eq!(
            client.accept_snapshot(SnapshotPacket {
                generation: 1,
                sequence: 1,
                payload: 0x05,
            }),
            Err(StatusGateError::Closed)
        );
    }

    #[test]
    fn revocation_clears_snapshot_and_blocks_future_status() {
        let (mut client, mut server, offer) = endpoints();
        activate(&mut client, &mut server, offer);
        let initial = SnapshotPacket {
            generation: 1,
            sequence: 7,
            payload: 0x01,
        };
        server.accept_snapshot(initial).unwrap();
        client.accept_snapshot(initial).unwrap();
        assert!(client.visible().is_ok());

        client.revoke();
        assert!(!client.payload_ready());
        assert_eq!(client.visible(), Err(StatusGateError::Revoked));
        assert_eq!(
            client.accept_snapshot(SnapshotPacket {
                generation: 1,
                sequence: 8,
                payload: 0x05,
            }),
            Err(StatusGateError::Revoked)
        );
    }

    #[test]
    fn snapshot_ordering_and_generation_rules_apply_only_after_activation() {
        let (mut client, mut server, offer) = endpoints();
        activate(&mut client, &mut server, offer);
        let initial = SnapshotPacket {
            generation: 1,
            sequence: 7,
            payload: 0x01,
        };
        client.accept_snapshot(initial).unwrap();
        assert_eq!(
            client.accept_snapshot(SnapshotPacket {
                generation: 1,
                sequence: 9,
                payload: 0x05,
            }),
            Ok(PacketResult::Accepted(FlagsV1 {
                online: true,
                muted: false,
                charging: true,
            }))
        );
        assert_eq!(
            client.accept_snapshot(SnapshotPacket {
                generation: 1,
                sequence: 9,
                payload: 0x05,
            }),
            Ok(PacketResult::DuplicateIdempotent)
        );
        assert_eq!(
            client.accept_snapshot(SnapshotPacket {
                generation: 1,
                sequence: 8,
                payload: 0x02,
            }),
            Err(StatusGateError::PacketRejected(RejectReason::StaleSequence))
        );
        assert_eq!(
            client.accept_snapshot(SnapshotPacket {
                generation: 2,
                sequence: 1,
                payload: 0x02,
            }),
            Err(StatusGateError::PacketRejected(
                RejectReason::StaleGeneration
            ))
        );
        assert_eq!(client.visible().unwrap().encode(), 0x05);
        client
            .begin_generation(SnapshotPacket {
                generation: 2,
                sequence: 1,
                payload: 0x02,
            })
            .unwrap();
        assert_eq!(client.visible().unwrap().encode(), 0x02);
    }

    #[test]
    fn joined_schedule_selects_nonfirst_profile_and_contains_status_faults() {
        let (mut client, mut server, offer) = endpoints();

        // The synthetic carrier relays exact OFFER/SELECT/CONFIRM/READY
        // records. The responder only admits the second descriptor.
        let select = SyntheticCarrier::relay(&mut server, &offer).unwrap();
        assert_eq!(select, [0x4f, 0x5a, 0x4d, 0x42, 1, 2, 0, 1, 1]);
        assert!(!client.payload_ready());
        assert!(!server.payload_ready());
        let first = SnapshotPacket {
            generation: 4,
            sequence: 1,
            payload: 0x05,
        };
        assert_eq!(
            client.accept_snapshot(first),
            Err(StatusGateError::NotReady)
        );

        let confirm = SyntheticCarrier::relay(&mut client, &select).unwrap();
        assert_eq!(confirm, [0x4f, 0x5a, 0x4d, 0x42, 1, 3, 0, 1, 1]);
        let ready = SyntheticCarrier::relay(&mut server, &confirm).unwrap();
        assert_eq!(ready, [0x4f, 0x5a, 0x4d, 0x42, 1, 4, 0, 1, 1]);
        server.ready_sent().unwrap();
        assert!(server.payload_ready());
        assert!(!client.payload_ready());
        assert_eq!(
            client.accept_snapshot(first),
            Err(StatusGateError::NotReady)
        );
        assert!(SyntheticCarrier::relay(&mut client, &ready)
            .unwrap()
            .is_empty());
        assert!(client.payload_ready());

        // Exercise every valid flags-v1 byte after READY; 0x05 is the pinned
        // vector and remains visible after stale and malformed packets.
        for (offset, payload) in (0u8..=7).enumerate() {
            let packet = SnapshotPacket {
                generation: 4,
                sequence: offset as u64 + 1,
                payload,
            };
            assert!(matches!(
                client.accept_snapshot(packet),
                Ok(PacketResult::Accepted(_))
            ));
        }
        let latest = SnapshotPacket {
            generation: 4,
            sequence: 9,
            payload: 0x05,
        };
        client.accept_snapshot(latest).unwrap();
        assert_eq!(client.visible().unwrap().encode(), 0x05);

        assert_eq!(
            client.accept_snapshot(latest),
            Ok(PacketResult::DuplicateIdempotent)
        );
        assert_eq!(
            client.accept_snapshot(SnapshotPacket {
                generation: 4,
                sequence: 8,
                payload: 0x02,
            }),
            Err(StatusGateError::PacketRejected(RejectReason::StaleSequence))
        );
        assert_eq!(
            client.accept_snapshot(SnapshotPacket {
                generation: 3,
                sequence: 10,
                payload: 0x02,
            }),
            Err(StatusGateError::PacketRejected(
                RejectReason::StaleGeneration
            ))
        );
        for payload in 0x08..=u8::MAX {
            assert_eq!(
                client.accept_snapshot(SnapshotPacket {
                    generation: 4,
                    sequence: 10,
                    payload,
                }),
                Err(StatusGateError::PacketRejected(
                    RejectReason::InvalidPayload(
                        crate::status_wire_model::CodecError::ReservedBitsSet
                    )
                )),
                "reserved payload {payload:#04x} was not rejected"
            );
            assert_eq!(client.visible().unwrap().encode(), 0x05);
        }
        assert_eq!(
            IndicatorFlags::decode(&[]),
            Err(crate::status_profile::DecodeError::InvalidLength)
        );
        assert_eq!(
            IndicatorFlags::decode(&[0x05, 0]),
            Err(crate::status_profile::DecodeError::InvalidLength)
        );
        assert_eq!(client.visible().unwrap().encode(), 0x05);
    }

    #[test]
    fn duplicate_trailing_and_oversize_control_records_close_before_payload() {
        let (mut client, mut server, offer) = endpoints();
        let select = SyntheticCarrier::relay(&mut server, &offer).unwrap();

        // Repeating SELECT is a wrong turn and closes the local endpoint.
        client.receive_control(&select).unwrap();
        assert_eq!(
            client.receive_control(&select),
            Err(StatusGateError::Bootstrap(BootstrapError::WrongTurn))
        );
        assert_eq!(
            client.accept_snapshot(SnapshotPacket {
                generation: 1,
                sequence: 1,
                payload: 0x05,
            }),
            Err(StatusGateError::Closed)
        );

        let (mut trailing_client, _, trailing_offer) = endpoints();
        let valid_select = {
            let (_, mut responder, _) = endpoints();
            SyntheticCarrier::relay(&mut responder, &trailing_offer).unwrap()
        };
        let mut trailing = valid_select;
        trailing.push(0);
        assert_eq!(
            trailing_client.receive_control(&trailing),
            Err(StatusGateError::Bootstrap(BootstrapError::MalformedRecord))
        );
        assert_eq!(trailing_client.visible(), Err(StatusGateError::Closed));

        let (mut oversize_client, _, _) = endpoints();
        let mut oversize = vec![0x4f, 0x5a, 0x4d, 0x42, 1, 2, 0x02, 0x02];
        oversize.resize(8 + 514, 0);
        assert_eq!(
            oversize_client.receive_control(&oversize),
            Err(StatusGateError::Bootstrap(BootstrapError::RecordTooLarge))
        );
        assert_eq!(
            oversize_client.accept_snapshot(SnapshotPacket {
                generation: 1,
                sequence: 1,
                payload: 0x05,
            }),
            Err(StatusGateError::Closed)
        );
    }
}
