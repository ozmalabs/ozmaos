//! Model of SDK mapping-bootstrap-v1 control records and activation gating.
//!
//! The SDK contract requires a fresh, authenticated, ordered, reliable,
//! bidirectional channel whose attachment, service instance, and caller scope
//! are already bound. This module models those preconditions and the four
//! control turns; it does not create or authenticate such a channel.

use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const MAGIC: &[u8; 4] = b"OZMB";
const VERSION: u8 = 1;
const HEADER_LEN: usize = 8;
const MAX_RECORD_PAYLOAD: usize = 513;
const MAX_PROFILES: usize = 16;
const MAX_BINDING_ID_BYTES: usize = 256;
const BINDING_DOMAIN: &[u8] = b"ozma.mapping-bootstrap.channel-binding.v1\0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelContext {
    pub fresh: bool,
    pub authenticated: bool,
    pub ordered: bool,
    pub reliable: bool,
    pub bidirectional: bool,
    pub attachment: String,
    pub service_instance: String,
    pub caller_scope: String,
}

impl ChannelContext {
    fn validate(&self) -> Result<(), BootstrapError> {
        if !self.fresh
            || !self.authenticated
            || !self.ordered
            || !self.reliable
            || !self.bidirectional
            || self.attachment.is_empty()
            || self.service_instance.is_empty()
            || self.caller_scope.is_empty()
        {
            return Err(BootstrapError::ChannelPrecondition);
        }
        for value in [&self.attachment, &self.service_instance, &self.caller_scope] {
            if value.len() > MAX_BINDING_ID_BYTES || value.chars().any(char::is_control) {
                return Err(BootstrapError::InvalidBindingIdentifier);
            }
        }
        Ok(())
    }

    /// Return a canonical local key for the channel's attachment, service, and
    /// caller scope. A transport adapter may compare this with independently
    /// authenticated peer context before allowing bootstrap records or payload.
    /// The digest is not itself proof that either context is authentic.
    pub fn binding_key(&self) -> Result<ChannelBindingKey, BootstrapError> {
        self.validate()?;
        let mut hasher = Sha256::new();
        hasher.update(BINDING_DOMAIN);
        for value in [&self.attachment, &self.service_instance, &self.caller_scope] {
            hasher.update((value.len() as u64).to_be_bytes());
            hasher.update(value.as_bytes());
        }
        Ok(ChannelBindingKey(hasher.finalize().into()))
    }
}

/// Domain-separated digest of the local attachment/service/caller tuple.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChannelBindingKey(pub [u8; 32]);

/// SHA-256 over the exact descriptor octets, without parsing or reserializing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProfileKey(pub [u8; 32]);

impl ProfileKey {
    pub fn from_descriptor_octets(octets: &[u8]) -> Self {
        Self(Sha256::digest(octets).into())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootstrapError {
    ChannelPrecondition,
    NoOffer,
    TooManyProfiles,
    DuplicateProfile,
    MalformedRecord,
    RecordTooLarge,
    WrongTurn,
    NoCommonProfile,
    AdmissionRevoked,
    InvalidBindingIdentifier,
    IndexOutOfRange,
    SelectionMismatch,
    NotReady,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    AwaitSelect,
    AwaitConfirm,
    AwaitReady,
    ReadyPending,
    Active,
    Closed,
}

#[derive(Debug, Clone)]
pub struct Initiator {
    _context: ChannelContext,
    offer: Vec<ProfileKey>,
    currently_admitted: BTreeSet<ProfileKey>,
    selected: Option<ProfileKey>,
    phase: Phase,
}

#[derive(Debug, Clone)]
pub struct Responder {
    _context: ChannelContext,
    currently_admitted: BTreeSet<ProfileKey>,
    offer: Vec<ProfileKey>,
    selected_index: Option<u8>,
    phase: Phase,
}

impl Initiator {
    /// Create an initiator after local policy has filtered its preferred offer.
    /// The caller supplies already-admitted raw descriptor keys.
    pub fn start(
        context: ChannelContext,
        offer: Vec<ProfileKey>,
        admitted: impl IntoIterator<Item = ProfileKey>,
    ) -> Result<(Self, Vec<u8>), BootstrapError> {
        context.validate()?;
        validate_keys(&offer)?;
        let currently_admitted: BTreeSet<_> = admitted.into_iter().collect();
        if offer.iter().any(|key| !currently_admitted.contains(key)) {
            return Err(BootstrapError::AdmissionRevoked);
        }
        let mut payload = Vec::with_capacity(1 + offer.len() * 32);
        payload.push(offer.len() as u8);
        for key in &offer {
            payload.extend_from_slice(&key.0);
        }
        let wire = encode_record(0x01, &payload)?;
        Ok((
            Self {
                _context: context,
                offer,
                currently_admitted,
                selected: None,
                phase: Phase::AwaitSelect,
            },
            wire,
        ))
    }

    /// Update current authority before the peer confirms a selection.
    pub fn replace_admission(&mut self, admitted: impl IntoIterator<Item = ProfileKey>) {
        self.currently_admitted = admitted.into_iter().collect();
    }

    pub fn receive(&mut self, wire: &[u8]) -> Result<Vec<u8>, BootstrapError> {
        let result = self.receive_inner(wire);
        if result.is_err() {
            self.phase = Phase::Closed;
        }
        result
    }

    fn receive_inner(&mut self, wire: &[u8]) -> Result<Vec<u8>, BootstrapError> {
        if self.phase != Phase::AwaitSelect && self.phase != Phase::AwaitReady {
            return Err(if self.phase == Phase::Closed {
                BootstrapError::Closed
            } else {
                BootstrapError::WrongTurn
            });
        }
        let (kind, payload) = decode_record(wire)?;
        match (self.phase, kind) {
            (Phase::AwaitSelect, 0x05) if payload.is_empty() => {
                self.phase = Phase::Closed;
                Err(BootstrapError::NoCommonProfile)
            }
            (Phase::AwaitSelect, 0x02) => {
                let index = decode_index(payload)?;
                let key = *self
                    .offer
                    .get(index as usize)
                    .ok_or(BootstrapError::IndexOutOfRange)?;
                if !self.currently_admitted.contains(&key) {
                    self.phase = Phase::Closed;
                    return encode_record(0x05, &[]);
                }
                self.selected = Some(key);
                self.phase = Phase::AwaitReady;
                encode_record(0x03, &[index])
            }
            (Phase::AwaitReady, 0x05) if payload.is_empty() => {
                self.phase = Phase::Closed;
                Err(BootstrapError::NoCommonProfile)
            }
            (Phase::AwaitReady, 0x04) => {
                let index = decode_index(payload)?;
                let selected = *self
                    .offer
                    .get(index as usize)
                    .ok_or(BootstrapError::IndexOutOfRange)?;
                if self.selected != Some(selected) {
                    return Err(BootstrapError::SelectionMismatch);
                }
                if !self.currently_admitted.contains(&selected) {
                    return Err(BootstrapError::AdmissionRevoked);
                }
                self.phase = Phase::Active;
                Ok(Vec::new())
            }
            _ => Err(BootstrapError::WrongTurn),
        }
    }

    pub fn payload_ready(&self) -> bool {
        self.phase == Phase::Active
    }

    /// Selected raw descriptor key, once the peer's SELECT was accepted.
    pub fn selected_profile(&self) -> Option<ProfileKey> {
        self.selected
    }

    /// Retire provisional or active binding state when the channel closes.
    pub fn close(&mut self) {
        self.phase = Phase::Closed;
    }
}

impl Responder {
    pub fn new(
        context: ChannelContext,
        understood_and_admitted: impl IntoIterator<Item = ProfileKey>,
    ) -> Result<Self, BootstrapError> {
        context.validate()?;
        Ok(Self {
            _context: context,
            currently_admitted: understood_and_admitted.into_iter().collect(),
            offer: Vec::new(),
            selected_index: None,
            phase: Phase::AwaitConfirm,
        })
    }

    /// Recheck authority after SELECT and before READY.
    pub fn replace_admission(&mut self, admitted: impl IntoIterator<Item = ProfileKey>) {
        self.currently_admitted = admitted.into_iter().collect();
    }

    pub fn receive(&mut self, wire: &[u8]) -> Result<Vec<u8>, BootstrapError> {
        let result = self.receive_inner(wire);
        if result.is_err() {
            self.phase = Phase::Closed;
        }
        result
    }

    fn receive_inner(&mut self, wire: &[u8]) -> Result<Vec<u8>, BootstrapError> {
        let (kind, payload) = decode_record(wire)?;
        match (self.phase, kind) {
            (Phase::AwaitConfirm, 0x01) => {
                let offered = decode_offer(payload)?;
                let Some(index) = offered
                    .iter()
                    .position(|key| self.currently_admitted.contains(key))
                else {
                    self.phase = Phase::Closed;
                    return encode_record(0x05, &[]);
                };
                self.offer = offered;
                self.selected_index = Some(index as u8);
                self.phase = Phase::AwaitReady;
                encode_record(0x02, &[index as u8])
            }
            (Phase::AwaitReady, 0x05) if payload.is_empty() => {
                self.phase = Phase::Closed;
                Err(BootstrapError::NoCommonProfile)
            }
            (Phase::AwaitReady, 0x03) => {
                let index = decode_index(payload)?;
                if self.selected_index != Some(index) {
                    return Err(BootstrapError::SelectionMismatch);
                }
                let key = self.offer[index as usize];
                if !self.currently_admitted.contains(&key) {
                    self.phase = Phase::Closed;
                    return encode_record(0x05, &[]);
                }
                let ready = encode_record(0x04, &[index])?;
                // The carrier must call `ready_sent` only after its complete
                // write succeeds; until then payload remains inadmissible.
                self.phase = Phase::ReadyPending;
                Ok(ready)
            }
            _ => Err(BootstrapError::WrongTurn),
        }
    }

    pub fn payload_ready(&self) -> bool {
        self.phase == Phase::Active
    }

    /// Selected raw descriptor key, once an offered descriptor was selected.
    pub fn selected_profile(&self) -> Option<ProfileKey> {
        self.selected_index
            .and_then(|index| self.offer.get(index as usize).copied())
    }

    /// Model the carrier having completely emitted READY. A write failure or
    /// channel close must not call this method.
    pub fn ready_sent(&mut self) -> Result<(), BootstrapError> {
        if self.phase != Phase::ReadyPending {
            return Err(if self.phase == Phase::Closed {
                BootstrapError::Closed
            } else {
                BootstrapError::WrongTurn
            });
        }
        let selected = self
            .selected_profile()
            .ok_or(BootstrapError::SelectionMismatch)?;
        if !self.currently_admitted.contains(&selected) {
            self.phase = Phase::Closed;
            return Err(BootstrapError::AdmissionRevoked);
        }
        self.phase = Phase::Active;
        Ok(())
    }

    /// Retire provisional or active binding state when the channel closes.
    pub fn close(&mut self) {
        self.phase = Phase::Closed;
    }
}

fn validate_keys(keys: &[ProfileKey]) -> Result<(), BootstrapError> {
    if keys.is_empty() {
        return Err(BootstrapError::NoOffer);
    }
    if keys.len() > MAX_PROFILES {
        return Err(BootstrapError::TooManyProfiles);
    }
    let unique: BTreeSet<_> = keys.iter().copied().collect();
    if unique.len() != keys.len() {
        return Err(BootstrapError::DuplicateProfile);
    }
    Ok(())
}

fn decode_offer(payload: &[u8]) -> Result<Vec<ProfileKey>, BootstrapError> {
    if payload.is_empty() {
        return Err(BootstrapError::MalformedRecord);
    }
    let count = payload[0] as usize;
    if count == 0 {
        return Err(BootstrapError::NoOffer);
    }
    if count > MAX_PROFILES {
        return Err(BootstrapError::TooManyProfiles);
    }
    if payload.len() != 1 + count * 32 {
        return Err(BootstrapError::MalformedRecord);
    }
    let mut keys = Vec::with_capacity(count);
    for chunk in payload[1..].chunks(32) {
        let key: [u8; 32] = chunk
            .try_into()
            .map_err(|_| BootstrapError::MalformedRecord)?;
        keys.push(ProfileKey(key));
    }
    validate_keys(&keys)?;
    Ok(keys)
}

fn decode_index(payload: &[u8]) -> Result<u8, BootstrapError> {
    if payload.len() != 1 {
        return Err(BootstrapError::MalformedRecord);
    }
    Ok(payload[0])
}

fn encode_record(kind: u8, payload: &[u8]) -> Result<Vec<u8>, BootstrapError> {
    if payload.len() > MAX_RECORD_PAYLOAD || payload.len() > u16::MAX as usize {
        return Err(BootstrapError::RecordTooLarge);
    }
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(kind);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

fn decode_record(wire: &[u8]) -> Result<(u8, &[u8]), BootstrapError> {
    if wire.len() < HEADER_LEN || &wire[..4] != MAGIC || wire[4] != VERSION {
        return Err(BootstrapError::MalformedRecord);
    }
    let len = u16::from_be_bytes([wire[6], wire[7]]) as usize;
    if len > MAX_RECORD_PAYLOAD {
        return Err(BootstrapError::RecordTooLarge);
    }
    if wire.len() != HEADER_LEN + len {
        return Err(BootstrapError::MalformedRecord);
    }
    Ok((wire[5], &wire[HEADER_LEN..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> ChannelContext {
        ChannelContext {
            fresh: true,
            authenticated: true,
            ordered: true,
            reliable: true,
            bidirectional: true,
            attachment: "attachment-7".into(),
            service_instance: "status-service-2".into(),
            caller_scope: "dashboard-session-4".into(),
        }
    }

    fn key(byte: u8) -> ProfileKey {
        ProfileKey([byte; 32])
    }

    fn record(kind: u8, payload: &[u8]) -> Vec<u8> {
        encode_record(kind, payload).unwrap()
    }

    #[test]
    fn exact_sdk_vector_selects_second_profile_and_blocks_payload_until_ready() {
        let first = key(0x11);
        let second = key(0x22);
        let (mut initiator, offer) =
            Initiator::start(context(), vec![first, second], [first, second]).unwrap();
        assert_eq!(&offer[..8], &[0x4f, 0x5a, 0x4d, 0x42, 1, 1, 0, 0x41]);
        assert!(!initiator.payload_ready());

        let mut responder = Responder::new(context(), [second]).unwrap();
        let select = responder.receive(&offer).unwrap();
        assert_eq!(select, [0x4f, 0x5a, 0x4d, 0x42, 1, 2, 0, 1, 1]);
        assert!(!responder.payload_ready());

        let confirm = initiator.receive(&select).unwrap();
        assert_eq!(confirm, [0x4f, 0x5a, 0x4d, 0x42, 1, 3, 0, 1, 1]);
        assert!(!initiator.payload_ready());

        let ready = responder.receive(&confirm).unwrap();
        assert_eq!(ready, [0x4f, 0x5a, 0x4d, 0x42, 1, 4, 0, 1, 1]);
        assert!(!responder.payload_ready());
        assert!(!initiator.payload_ready());

        responder.ready_sent().unwrap();
        assert!(responder.payload_ready());
        assert!(initiator.receive(&ready).unwrap().is_empty());
        assert!(initiator.payload_ready());
    }

    #[test]
    fn channel_close_retires_binding_even_after_activation() {
        let selected = key(2);
        let (mut initiator, offer) =
            Initiator::start(context(), vec![selected], [selected]).unwrap();
        let mut responder = Responder::new(context(), [selected]).unwrap();
        let select = responder.receive(&offer).unwrap();
        let confirm = initiator.receive(&select).unwrap();
        let ready = responder.receive(&confirm).unwrap();
        responder.ready_sent().unwrap();
        initiator.receive(&ready).unwrap();
        assert!(initiator.payload_ready());
        assert!(responder.payload_ready());
        initiator.close();
        responder.close();
        assert!(!initiator.payload_ready());
        assert!(!responder.payload_ready());
    }

    #[test]
    fn raw_descriptor_octets_define_the_profile_key() {
        let descriptor = b"immutable descriptor bytes\n";
        assert_eq!(
            ProfileKey::from_descriptor_octets(descriptor),
            ProfileKey(Sha256::digest(descriptor).into())
        );
        assert_ne!(
            ProfileKey::from_descriptor_octets(descriptor),
            ProfileKey::from_descriptor_octets(b"immutable descriptor bytes")
        );
    }

    #[test]
    fn channel_binding_key_is_canonical_and_scoped_to_all_three_identifiers() {
        let base = context();
        let key = base.binding_key().unwrap();
        assert_eq!(key, context().binding_key().unwrap());

        let mut other_attachment = base.clone();
        other_attachment.attachment.push_str("-other");
        assert_ne!(key, other_attachment.binding_key().unwrap());
        let mut other_service = base.clone();
        other_service.service_instance.push_str("-other");
        assert_ne!(key, other_service.binding_key().unwrap());
        let mut other_caller = base.clone();
        other_caller.caller_scope.push_str("-other");
        assert_ne!(key, other_caller.binding_key().unwrap());
    }

    #[test]
    fn rejects_unbounded_or_control_character_binding_identifiers() {
        let mut too_long = context();
        too_long.attachment = "x".repeat(MAX_BINDING_ID_BYTES + 1);
        assert_eq!(
            Initiator::start(too_long, vec![key(1)], [key(1)]).unwrap_err(),
            BootstrapError::InvalidBindingIdentifier
        );
        let mut too_long_key = context();
        too_long_key.attachment = "x".repeat(MAX_BINDING_ID_BYTES + 1);
        assert_eq!(
            too_long_key.binding_key().unwrap_err(),
            BootstrapError::InvalidBindingIdentifier
        );
        let mut control = context();
        control.caller_scope.push('\n');
        assert_eq!(
            Responder::new(control, [key(1)]).unwrap_err(),
            BootstrapError::InvalidBindingIdentifier
        );
        let mut control_key = context();
        control_key.caller_scope.push('\n');
        assert_eq!(
            control_key.binding_key().unwrap_err(),
            BootstrapError::InvalidBindingIdentifier
        );
    }

    #[test]
    fn no_intersection_rejects_without_payload_activation() {
        let (mut initiator, offer) = Initiator::start(context(), vec![key(1)], [key(1)]).unwrap();
        let mut responder = Responder::new(context(), [key(2)]).unwrap();
        let reject = responder.receive(&offer).unwrap();
        assert_eq!(reject, [0x4f, 0x5a, 0x4d, 0x42, 1, 5, 0, 0]);
        assert!(!responder.payload_ready());
        assert_eq!(
            initiator.receive(&reject),
            Err(BootstrapError::NoCommonProfile)
        );
        assert!(!initiator.payload_ready());
    }

    #[test]
    fn both_peers_recheck_authority_before_activation() {
        let selected = key(2);
        let (mut initiator, offer) =
            Initiator::start(context(), vec![key(1), selected], [key(1), selected]).unwrap();
        let mut responder = Responder::new(context(), [selected]).unwrap();
        let select = responder.receive(&offer).unwrap();
        initiator.replace_admission([key(1)]);
        let reject = initiator.receive(&select).unwrap();
        assert_eq!(reject, record(0x05, &[]));
        assert_eq!(
            responder.receive(&reject),
            Err(BootstrapError::NoCommonProfile)
        );
        assert!(!initiator.payload_ready());
        assert!(!responder.payload_ready());

        let (mut initiator, offer) =
            Initiator::start(context(), vec![key(1), selected], [key(1), selected]).unwrap();
        let mut responder = Responder::new(context(), [selected]).unwrap();
        let select = responder.receive(&offer).unwrap();
        let confirm = initiator.receive(&select).unwrap();
        responder.replace_admission([]);
        assert_eq!(responder.receive(&confirm).unwrap(), record(0x05, &[]));
        assert!(!responder.payload_ready());
    }

    #[test]
    fn responder_rechecks_admission_after_ready_write_before_activation() {
        let selected = key(2);
        let (mut initiator, offer) =
            Initiator::start(context(), vec![selected], [selected]).unwrap();
        let mut responder = Responder::new(context(), [selected]).unwrap();
        let select = responder.receive(&offer).unwrap();
        let confirm = initiator.receive(&select).unwrap();
        let ready = responder.receive(&confirm).unwrap();
        assert_eq!(ready, record(0x04, &[0]));
        assert!(!responder.payload_ready());

        responder.replace_admission([]);
        assert_eq!(
            responder.ready_sent(),
            Err(BootstrapError::AdmissionRevoked)
        );
        assert!(!responder.payload_ready());
        assert_eq!(responder.selected_profile(), Some(selected));
    }

    #[test]
    fn rejects_invalid_channel_offer_bounds_duplicate_keys_and_bad_indices() {
        let mut bad_context = context();
        bad_context.authenticated = false;
        assert_eq!(
            Initiator::start(bad_context, vec![key(1)], [key(1)]).unwrap_err(),
            BootstrapError::ChannelPrecondition
        );
        assert_eq!(
            Initiator::start(context(), vec![], []).unwrap_err(),
            BootstrapError::NoOffer
        );
        assert_eq!(
            Initiator::start(context(), vec![key(1), key(1)], [key(1)]).unwrap_err(),
            BootstrapError::DuplicateProfile
        );
        let too_many: Vec<_> = (0..17).map(key).collect();
        assert_eq!(
            Initiator::start(context(), too_many.clone(), too_many).unwrap_err(),
            BootstrapError::TooManyProfiles
        );

        let (mut initiator, _) = Initiator::start(context(), vec![key(1)], [key(1)]).unwrap();
        assert_eq!(
            initiator.receive(&record(0x02, &[1])),
            Err(BootstrapError::IndexOutOfRange)
        );
        assert!(!initiator.payload_ready());
    }

    #[test]
    fn responder_rejects_duplicate_offer_keys_and_mismatched_confirmation() {
        let mut responder = Responder::new(context(), [key(7)]).unwrap();
        let mut payload = vec![2];
        payload.extend_from_slice(&key(7).0);
        payload.extend_from_slice(&key(7).0);
        let duplicate_offer = record(0x01, &payload);
        assert_eq!(
            responder.receive(&duplicate_offer),
            Err(BootstrapError::DuplicateProfile)
        );

        let (_initiator, offer) =
            Initiator::start(context(), vec![key(7), key(8)], [key(7), key(8)]).unwrap();
        let mut responder = Responder::new(context(), [key(7)]).unwrap();
        let select = responder.receive(&offer).unwrap();
        assert_eq!(select, record(0x02, &[0]));
        let wrong_confirm = record(0x03, &[1]);
        assert_eq!(
            responder.receive(&wrong_confirm),
            Err(BootstrapError::SelectionMismatch)
        );
        assert!(!responder.payload_ready());
    }

    #[test]
    fn malformed_and_wrong_turn_records_close_the_model() {
        let (mut initiator, _) = Initiator::start(context(), vec![key(1)], [key(1)]).unwrap();
        let mut bad_magic = record(0x02, &[0]);
        bad_magic[0] ^= 1;
        assert_eq!(
            initiator.receive(&bad_magic),
            Err(BootstrapError::MalformedRecord)
        );
        assert!(!initiator.payload_ready());
        assert_eq!(
            initiator.receive(&record(0x02, &[0])),
            Err(BootstrapError::Closed)
        );

        let mut trailing = record(0x02, &[0]);
        trailing.push(0);
        let (mut initiator, _) = Initiator::start(context(), vec![key(1)], [key(1)]).unwrap();
        assert_eq!(
            initiator.receive(&trailing),
            Err(BootstrapError::MalformedRecord)
        );

        let mut responder = Responder::new(context(), [key(1)]).unwrap();
        assert_eq!(
            responder.receive(&record(0x03, &[0])),
            Err(BootstrapError::WrongTurn)
        );
        assert!(!responder.payload_ready());
    }

    #[test]
    fn rejects_oversize_record_before_processing_payload() {
        let mut wire = vec![0; HEADER_LEN + MAX_RECORD_PAYLOAD + 1];
        wire[..4].copy_from_slice(MAGIC);
        wire[4] = VERSION;
        wire[5] = 0x02;
        wire[6..8].copy_from_slice(&((MAX_RECORD_PAYLOAD + 1) as u16).to_be_bytes());
        let (mut initiator, _) = Initiator::start(context(), vec![key(1)], [key(1)]).unwrap();
        assert_eq!(
            initiator.receive(&wire),
            Err(BootstrapError::RecordTooLarge)
        );
        assert!(!initiator.payload_ready());
    }
}
