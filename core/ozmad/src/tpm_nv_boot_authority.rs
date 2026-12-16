//! Model-only state machine for a dual-slot TPM NV boot authority.
//!
//! A TPM monotonic counter selects one of two small NV records. Counter value
//! `n` selects slot `n & 1`; a writer stages the complete next record in the
//! other slot, reads it back, and increments the counter only after the staged
//! record is verified. The counter increment is the commit point. This makes
//! a power cut before the increment select the old record and a cut after it
//! select the new record.
//!
//! This module is only a protocol state machine. No TPM transport, NV-index
//! provisioning, authorization policy, UEFI reader, or production caller is
//! installed. A real transport must use hardware-protected indices, hold an
//! exclusive writer session across each read/verify/write/increment sequence,
//! report its actual NV slot capacity, and fail closed on missing or reset
//! state. A `swtpm` transport is emulation evidence only.

use crate::platform_update_authority::{
    BootMetadataCommit, BootMetadataSnapshot, BootMetadataState, BootMetadataTransactionId,
    BootMetadataTransactions, PlatformUpdateError, ProtectedRollbackFloor, RollbackFloorAdvance,
    RollbackFloorState,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

const RECORD_VERSION: u32 = 1;
const MAX_RECORD_BYTES: usize = 4096;

/// A transport session is an exclusive writer/read transaction over the
/// configured TPM NV indices. Its lifetime must cover every operation using
/// it. Production implementations must back this with TPM index authorization
/// and a cross-process owner lock; TPM command serialization alone is not
/// enough to serialize a multi-command transaction.
pub trait TpmNvSession {
    fn read_counter(&mut self) -> Result<u64, TpmNvError>;
    /// Return exactly the currently length-framed record, excluding unused
    /// bytes in the fixed-size TPM NV index. A real transport must reject a
    /// missing, truncated, or out-of-capacity length prefix.
    fn read_slot(&mut self, slot: u8) -> Result<Vec<u8>, TpmNvError>;
    /// Replace one slot using a bounded length-prefixed record. A torn write
    /// must remain detectable by readback and must never alter the counter.
    fn write_slot(&mut self, slot: u8, bytes: &[u8]) -> Result<(), TpmNvError>;
    /// Maximum encoded record bytes supported by one slot, after its framing.
    fn slot_capacity(&self) -> usize;
    fn increment_counter(&mut self) -> Result<TpmIncrementResult, TpmNvError>;
}

/// Opens an exclusive TPM NV session. It does not provision or initialize
/// indices. A missing/unprovisioned index must return an error.
pub trait TpmNvTransport {
    fn exclusive_session(&mut self) -> Result<Box<dyn TpmNvSession + '_>, TpmNvError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TpmIncrementResult {
    Incremented,
    NotIncremented,
    OutcomeUnknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TpmNvError {
    Unavailable,
    AccessDenied,
    Capacity,
    Io,
}

impl fmt::Display for TpmNvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("TPM NV authority is unavailable"),
            Self::AccessDenied => f.write_str("TPM NV authority denied access"),
            Self::Capacity => f.write_str("TPM NV slot capacity is insufficient"),
            Self::Io => f.write_str("TPM NV operation failed"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordBody {
    version: u32,
    sequence: u64,
    floor: RollbackFloorState,
    metadata: BootMetadataState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EncodedRecord {
    body: RecordBody,
    sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SelectedRecord {
    sequence: u64,
    floor: RollbackFloorState,
    snapshot: BootMetadataSnapshot,
}

/// Implements the platform API over an exclusive dual-slot TPM NV transport.
/// The transport's configured NV counter is a commit sequence, while the
/// signed generation rollback index lives in each selected record's floor.
///
/// Existing NV indexes must be provisioned externally. Initial provisioning
/// is a platform-authority operation and is intentionally not performed by
/// this constructor or by normal runtime calls.
pub struct TpmNvBootAuthority<T> {
    transport: T,
}

impl<T: TpmNvTransport> TpmNvBootAuthority<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    pub fn into_transport(self) -> T {
        self.transport
    }

    fn selected(session: &mut dyn TpmNvSession) -> Result<SelectedRecord, PlatformUpdateError> {
        let sequence = session.read_counter().map_err(map_tpm_error)?;
        let slot = (sequence & 1) as u8;
        let bytes = session.read_slot(slot).map_err(map_tpm_error)?;
        let encoded = decode_record(&bytes)?;
        if encoded.body.sequence != sequence {
            return Err(PlatformUpdateError::Unavailable);
        }
        validate_body(&encoded.body)?;
        Ok(SelectedRecord {
            sequence,
            floor: encoded.body.floor,
            snapshot: BootMetadataSnapshot {
                revision: sequence,
                state: encoded.body.metadata,
            },
        })
    }

    fn stage_record(
        session: &mut dyn TpmNvSession,
        selected: &SelectedRecord,
        floor: RollbackFloorState,
        metadata: BootMetadataState,
    ) -> Result<BootMetadataTransactionId, PlatformUpdateError> {
        let sequence = selected
            .sequence
            .checked_add(1)
            .ok_or(PlatformUpdateError::NonIncreasingFloor)?;
        metadata.validate(&floor)?;
        let bytes = encode_record(RecordBody {
            version: RECORD_VERSION,
            sequence,
            floor,
            metadata,
        })?;
        if bytes.len() > MAX_RECORD_BYTES || bytes.len() > session.slot_capacity() {
            return Err(PlatformUpdateError::InvalidMetadata);
        }
        let slot = (sequence & 1) as u8;
        session.write_slot(slot, &bytes).map_err(map_tpm_error)?;
        let readback = session.read_slot(slot).map_err(map_tpm_error)?;
        if readback != bytes {
            return Err(PlatformUpdateError::BackendRejected);
        }
        let digest = hex(&Sha256::digest(&bytes));
        Ok(BootMetadataTransactionId(format!("{sequence}-{digest}")))
    }

    fn commit_staged(
        session: &mut dyn TpmNvSession,
        transaction: &BootMetadataTransactionId,
    ) -> Result<BootMetadataCommit, PlatformUpdateError> {
        let (sequence, expected_digest) = parse_transaction(transaction)?;
        let current = session.read_counter().map_err(map_tpm_error)?;
        if current.checked_add(1) != Some(sequence) {
            return Err(PlatformUpdateError::StaleMetadata);
        }
        let bytes = session
            .read_slot((sequence & 1) as u8)
            .map_err(map_tpm_error)?;
        let encoded = decode_record(&bytes)?;
        if encoded.body.sequence != sequence || hex(&Sha256::digest(&bytes)) != expected_digest {
            return Err(PlatformUpdateError::InvalidTransaction);
        }
        validate_body(&encoded.body)?;

        // The increment is the sole publication point. Its response may be
        // lost; readback determines which record the boot reader will select.
        let increment = session.increment_counter();
        let observed = session
            .read_counter()
            .map_err(|_| PlatformUpdateError::CommitOutcomeUnknown)?;
        if observed == sequence {
            let selected =
                Self::selected(session).map_err(|_| PlatformUpdateError::CommitOutcomeUnknown)?;
            if selected.sequence == sequence {
                return Ok(BootMetadataCommit::Committed);
            }
            return Err(PlatformUpdateError::CommitOutcomeUnknown);
        }
        if observed == current {
            return match increment {
                Ok(TpmIncrementResult::NotIncremented) => Ok(BootMetadataCommit::NotCommitted),
                Ok(TpmIncrementResult::Incremented | TpmIncrementResult::OutcomeUnknown)
                | Err(_) => Ok(BootMetadataCommit::OutcomeUnknown),
            };
        }
        Ok(BootMetadataCommit::OutcomeUnknown)
    }
}

impl<T: TpmNvTransport> ProtectedRollbackFloor for TpmNvBootAuthority<T> {
    fn read_floor(&mut self) -> Result<RollbackFloorState, PlatformUpdateError> {
        let mut session = self.transport.exclusive_session().map_err(map_tpm_error)?;
        Ok(Self::selected(&mut *session)?.floor)
    }

    fn compare_and_advance(
        &mut self,
        expected: &RollbackFloorState,
        next: &RollbackFloorState,
        expected_metadata: &BootMetadataSnapshot,
    ) -> Result<RollbackFloorAdvance, PlatformUpdateError> {
        let mut session = self.transport.exclusive_session().map_err(map_tpm_error)?;
        let selected = Self::selected(&mut *session)?;
        if &selected.floor != expected {
            return Err(PlatformUpdateError::StaleFloor);
        }
        if &selected.snapshot != expected_metadata {
            return Err(PlatformUpdateError::StaleMetadata);
        }
        next.validate()?;
        if next.rollback_index <= expected.rollback_index {
            return Err(PlatformUpdateError::NonIncreasingFloor);
        }
        selected.snapshot.state.validate(next)?;
        let transaction = Self::stage_record(
            &mut *session,
            &selected,
            next.clone(),
            selected.snapshot.state.clone(),
        )?;
        match Self::commit_staged(&mut *session, &transaction)? {
            BootMetadataCommit::Committed => Ok(RollbackFloorAdvance::Advanced),
            BootMetadataCommit::NotCommitted => Ok(RollbackFloorAdvance::NotAdvanced),
            BootMetadataCommit::OutcomeUnknown => Ok(RollbackFloorAdvance::OutcomeUnknown),
        }
    }
}

impl<T: TpmNvTransport> BootMetadataTransactions for TpmNvBootAuthority<T> {
    fn inspect(&mut self) -> Result<BootMetadataSnapshot, PlatformUpdateError> {
        let mut session = self.transport.exclusive_session().map_err(map_tpm_error)?;
        Ok(Self::selected(&mut *session)?.snapshot)
    }

    fn stage(
        &mut self,
        expected_revision: u64,
        expected_floor: &RollbackFloorState,
        next: &BootMetadataState,
    ) -> Result<BootMetadataTransactionId, PlatformUpdateError> {
        let mut session = self.transport.exclusive_session().map_err(map_tpm_error)?;
        let selected = Self::selected(&mut *session)?;
        if selected.sequence != expected_revision || &selected.floor != expected_floor {
            return Err(PlatformUpdateError::StaleMetadata);
        }
        next.validate(expected_floor)?;
        Self::stage_record(
            &mut *session,
            &selected,
            selected.floor.clone(),
            next.clone(),
        )
    }

    fn commit(
        &mut self,
        transaction: &BootMetadataTransactionId,
    ) -> Result<BootMetadataCommit, PlatformUpdateError> {
        let mut session = self.transport.exclusive_session().map_err(map_tpm_error)?;
        Self::commit_staged(&mut *session, transaction)
    }
}

fn validate_body(body: &RecordBody) -> Result<(), PlatformUpdateError> {
    if body.version != RECORD_VERSION {
        return Err(PlatformUpdateError::Unavailable);
    }
    body.floor.validate()?;
    body.metadata.validate(&body.floor)?;
    Ok(())
}

fn encode_record(body: RecordBody) -> Result<Vec<u8>, PlatformUpdateError> {
    validate_body(&body)?;
    let body_bytes = serde_json::to_vec(&body).map_err(|_| PlatformUpdateError::InvalidMetadata)?;
    let encoded = EncodedRecord {
        body,
        sha256: hex(&Sha256::digest(&body_bytes)),
    };
    serde_json::to_vec(&encoded).map_err(|_| PlatformUpdateError::InvalidMetadata)
}

fn decode_record(bytes: &[u8]) -> Result<EncodedRecord, PlatformUpdateError> {
    if bytes.is_empty() || bytes.len() > MAX_RECORD_BYTES {
        return Err(PlatformUpdateError::Unavailable);
    }
    let encoded: EncodedRecord =
        serde_json::from_slice(bytes).map_err(|_| PlatformUpdateError::Unavailable)?;
    let body_bytes =
        serde_json::to_vec(&encoded.body).map_err(|_| PlatformUpdateError::Unavailable)?;
    if encoded.sha256 != hex(&Sha256::digest(&body_bytes)) {
        return Err(PlatformUpdateError::Unavailable);
    }
    Ok(encoded)
}

fn parse_transaction(
    transaction: &BootMetadataTransactionId,
) -> Result<(u64, String), PlatformUpdateError> {
    let (sequence, digest) = transaction
        .0
        .split_once('-')
        .ok_or(PlatformUpdateError::InvalidTransaction)?;
    let sequence = sequence
        .parse::<u64>()
        .map_err(|_| PlatformUpdateError::InvalidTransaction)?;
    if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(PlatformUpdateError::InvalidTransaction);
    }
    Ok((sequence, digest.to_ascii_lowercase()))
}

fn map_tpm_error(error: TpmNvError) -> PlatformUpdateError {
    match error {
        TpmNvError::Capacity => PlatformUpdateError::InvalidMetadata,
        TpmNvError::Unavailable | TpmNvError::AccessDenied | TpmNvError::Io => {
            PlatformUpdateError::Unavailable
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

/// Transport model used only by crash-cut tests. It models an atomic TPM
/// counter increment and byte-addressable NV records; it does not model TPM
/// authorization, power-loss physics, or NV endurance.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform_update_authority::{advance_rollback_floor, GenerationReference};
    use std::sync::{Arc, Mutex, MutexGuard};

    #[derive(Debug, Clone)]
    struct ModelState {
        counter: u64,
        slots: [Vec<u8>; 2],
        capacity: usize,
        increment_unknown_after_apply: bool,
        increment_unknown_before_apply: bool,
        truncate_next_write: bool,
    }

    #[derive(Clone)]
    struct ModelTransport(Arc<Mutex<ModelState>>);

    struct ModelSession<'a>(MutexGuard<'a, ModelState>);

    impl TpmNvTransport for ModelTransport {
        fn exclusive_session(&mut self) -> Result<Box<dyn TpmNvSession + '_>, TpmNvError> {
            Ok(Box::new(ModelSession(self.0.lock().unwrap())))
        }
    }

    impl TpmNvSession for ModelSession<'_> {
        fn read_counter(&mut self) -> Result<u64, TpmNvError> {
            Ok(self.0.counter)
        }

        fn read_slot(&mut self, slot: u8) -> Result<Vec<u8>, TpmNvError> {
            self.0
                .slots
                .get(slot as usize)
                .cloned()
                .ok_or(TpmNvError::Io)
        }

        fn write_slot(&mut self, slot: u8, bytes: &[u8]) -> Result<(), TpmNvError> {
            if bytes.len() > self.0.capacity || slot > 1 {
                return Err(TpmNvError::Capacity);
            }
            let stored = if self.0.truncate_next_write {
                self.0.truncate_next_write = false;
                bytes[..bytes.len() / 2].to_vec()
            } else {
                bytes.to_vec()
            };
            self.0.slots[slot as usize] = stored;
            Ok(())
        }

        fn slot_capacity(&self) -> usize {
            self.0.capacity
        }

        fn increment_counter(&mut self) -> Result<TpmIncrementResult, TpmNvError> {
            if self.0.increment_unknown_before_apply {
                self.0.increment_unknown_before_apply = false;
                return Ok(TpmIncrementResult::OutcomeUnknown);
            }
            if self.0.counter == u64::MAX {
                return Err(TpmNvError::Io);
            }
            self.0.counter += 1;
            if self.0.increment_unknown_after_apply {
                self.0.increment_unknown_after_apply = false;
                return Ok(TpmIncrementResult::OutcomeUnknown);
            }
            Ok(TpmIncrementResult::Incremented)
        }
    }

    fn generation(index: u64, name: &str, digest_byte: char) -> GenerationReference {
        GenerationReference {
            rollback_index: index,
            generation_id: name.into(),
            artifact_sha256: digest_byte.to_string().repeat(64),
            boot_entry_id: format!("entry-{name}"),
        }
    }

    fn floor(index: u64, name: &str, digest_byte: char) -> RollbackFloorState {
        RollbackFloorState {
            rollback_index: index,
            generation_id: name.into(),
            artifact_sha256: digest_byte.to_string().repeat(64),
        }
    }

    fn metadata(active_index: u64, active_name: &str, active_digest: char) -> BootMetadataState {
        BootMetadataState {
            active: generation(active_index, active_name, active_digest),
            trial: None,
            recovery: generation(active_index, active_name, active_digest),
            trial_one_shot: false,
        }
    }

    fn authority(
        initial_floor: RollbackFloorState,
        initial_metadata: BootMetadataState,
    ) -> (TpmNvBootAuthority<ModelTransport>, ModelTransport) {
        let body = RecordBody {
            version: RECORD_VERSION,
            sequence: 0,
            floor: initial_floor,
            metadata: initial_metadata,
        };
        let bytes = encode_record(body).unwrap();
        let mut slots = [Vec::new(), Vec::new()];
        slots[0] = bytes;
        let transport = ModelTransport(Arc::new(Mutex::new(ModelState {
            counter: 0,
            slots,
            capacity: MAX_RECORD_BYTES,
            increment_unknown_after_apply: false,
            increment_unknown_before_apply: false,
            truncate_next_write: false,
        })));
        (TpmNvBootAuthority::new(transport.clone()), transport)
    }

    #[test]
    fn dual_slot_commit_selects_new_record_only_after_counter_increment() {
        let old_floor = floor(1, "generation-a", 'a');
        let old_metadata = metadata(1, "generation-a", 'a');
        let (mut authority, transport) = authority(old_floor.clone(), old_metadata.clone());
        let next_metadata = BootMetadataState {
            active: generation(2, "generation-b", 'b'),
            trial: None,
            recovery: generation(2, "generation-b", 'b'),
            trial_one_shot: false,
        };
        let transaction = authority.stage(0, &old_floor, &next_metadata).unwrap();
        assert_eq!(
            authority.inspect().unwrap(),
            BootMetadataSnapshot {
                revision: 0,
                state: old_metadata
            }
        );
        assert_eq!(transport.0.lock().unwrap().counter, 0);
        assert_eq!(
            authority.commit(&transaction).unwrap(),
            BootMetadataCommit::Committed
        );
        assert_eq!(
            authority.inspect().unwrap(),
            BootMetadataSnapshot {
                revision: 1,
                state: next_metadata
            }
        );
        assert_eq!(transport.0.lock().unwrap().counter, 1);
    }

    #[test]
    fn crash_after_staging_keeps_old_slot_selected_and_retry_can_replace_stage() {
        let old_floor = floor(1, "generation-a", 'a');
        let old_metadata = metadata(1, "generation-a", 'a');
        let (mut authority, transport) = authority(old_floor.clone(), old_metadata.clone());
        let abandoned = metadata(2, "generation-b", 'b');
        let _uncommitted = authority.stage(0, &old_floor, &abandoned).unwrap();
        drop(authority);

        let mut reopened = TpmNvBootAuthority::new(transport);
        assert_eq!(reopened.inspect().unwrap().revision, 0);
        let next = metadata(2, "generation-c", 'c');
        let transaction = reopened.stage(0, &old_floor, &next).unwrap();
        assert_eq!(
            reopened.commit(&transaction).unwrap(),
            BootMetadataCommit::Committed
        );
        assert_eq!(reopened.inspect().unwrap().state, next);
    }

    #[test]
    fn torn_inactive_slot_is_never_selected() {
        let old_floor = floor(1, "generation-a", 'a');
        let old_metadata = metadata(1, "generation-a", 'a');
        let (mut authority, transport) = authority(old_floor.clone(), old_metadata.clone());
        transport.0.lock().unwrap().truncate_next_write = true;
        assert_eq!(
            authority.stage(0, &old_floor, &metadata(2, "generation-b", 'b')),
            Err(PlatformUpdateError::BackendRejected)
        );
        assert_eq!(
            authority.inspect().unwrap(),
            BootMetadataSnapshot {
                revision: 0,
                state: old_metadata
            }
        );
    }

    #[test]
    fn lost_increment_reply_is_resolved_from_counter_and_selected_slot() {
        let old_floor = floor(1, "generation-a", 'a');
        let (mut authority, transport) =
            authority(old_floor.clone(), metadata(1, "generation-a", 'a'));
        let next = metadata(2, "generation-b", 'b');
        let transaction = authority.stage(0, &old_floor, &next).unwrap();
        transport.0.lock().unwrap().increment_unknown_after_apply = true;
        assert_eq!(
            authority.commit(&transaction).unwrap(),
            BootMetadataCommit::Committed
        );
        assert_eq!(authority.inspect().unwrap().state, next);
    }

    #[test]
    fn unchanged_counter_after_unknown_increment_keeps_old_record_selected() {
        let old_floor = floor(1, "generation-a", 'a');
        let old_metadata = metadata(1, "generation-a", 'a');
        let (mut authority, transport) = authority(old_floor.clone(), old_metadata.clone());
        let transaction = authority
            .stage(0, &old_floor, &metadata(2, "generation-b", 'b'))
            .unwrap();
        transport.0.lock().unwrap().increment_unknown_before_apply = true;
        assert_eq!(
            authority.commit(&transaction).unwrap(),
            BootMetadataCommit::OutcomeUnknown
        );
        assert_eq!(
            authority.inspect().unwrap(),
            BootMetadataSnapshot {
                revision: 0,
                state: old_metadata
            }
        );
    }

    #[test]
    fn floor_advance_and_metadata_commit_share_the_same_counter() {
        let old_floor = floor(1, "generation-a", 'a');
        let next_floor = floor(2, "generation-b", 'b');
        let next_metadata = metadata(2, "generation-b", 'b');
        let (mut authority, transport) = authority(old_floor.clone(), next_metadata.clone());
        let snapshot = authority.inspect().unwrap();
        assert_eq!(
            advance_rollback_floor(&mut authority, &snapshot, &old_floor, &next_floor),
            Ok(())
        );
        assert_eq!(authority.read_floor().unwrap(), next_floor);
        assert_eq!(authority.inspect().unwrap().revision, 1);
        assert_eq!(transport.0.lock().unwrap().counter, 1);
    }

    #[test]
    fn stale_staged_transaction_cannot_commit_after_another_stage_overwrites_slot() {
        let old_floor = floor(1, "generation-a", 'a');
        let (mut authority, _) = authority(old_floor.clone(), metadata(1, "generation-a", 'a'));
        let first = authority
            .stage(0, &old_floor, &metadata(2, "generation-b", 'b'))
            .unwrap();
        let second = authority
            .stage(0, &old_floor, &metadata(2, "generation-c", 'c'))
            .unwrap();
        assert_eq!(
            authority.commit(&first),
            Err(PlatformUpdateError::InvalidTransaction)
        );
        assert_eq!(
            authority.commit(&second).unwrap(),
            BootMetadataCommit::Committed
        );
        assert_eq!(
            authority.inspect().unwrap().state.active.generation_id,
            "generation-c"
        );
    }

    #[test]
    fn an_unprovisioned_or_mismatched_counter_record_fails_closed() {
        let (mut authority, transport) = authority(
            floor(1, "generation-a", 'a'),
            metadata(1, "generation-a", 'a'),
        );
        transport.0.lock().unwrap().counter = 3;
        assert_eq!(authority.inspect(), Err(PlatformUpdateError::Unavailable));
    }

    #[test]
    fn floor_advance_rejects_any_selectable_generation_below_new_floor() {
        let old_floor = floor(1, "generation-a", 'a');
        let mut current_metadata = metadata(2, "generation-b", 'b');
        current_metadata.trial = Some(generation(1, "generation-a", 'a'));
        current_metadata.trial_one_shot = true;
        let (mut authority, transport) = authority(old_floor.clone(), current_metadata.clone());
        let expected_metadata = authority.inspect().unwrap();
        let error = authority
            .compare_and_advance(
                &old_floor,
                &floor(2, "generation-b", 'b'),
                &expected_metadata,
            )
            .unwrap_err();
        assert_eq!(error, PlatformUpdateError::RollbackDenied);
        assert_eq!(authority.read_floor().unwrap(), old_floor);
        assert_eq!(authority.inspect().unwrap().state, current_metadata);
        assert_eq!(transport.0.lock().unwrap().counter, 0);
    }

    #[test]
    fn selected_record_checksum_corruption_fails_closed_without_old_slot_fallback() {
        let (mut authority, transport) = authority(
            floor(1, "generation-a", 'a'),
            metadata(1, "generation-a", 'a'),
        );
        let mut state = transport.0.lock().unwrap();
        let mut record: serde_json::Value = serde_json::from_slice(&state.slots[0]).unwrap();
        record["sha256"] = serde_json::Value::String("0".repeat(64));
        state.slots[0] = serde_json::to_vec(&record).unwrap();
        drop(state);
        assert_eq!(authority.inspect(), Err(PlatformUpdateError::Unavailable));
    }
}
