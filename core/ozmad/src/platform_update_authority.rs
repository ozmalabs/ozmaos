//! Contract boundary for platform-owned Core boot metadata and rollback state.
//!
//! This module deliberately has no filesystem, EFI-variable, QEMU, or software
//! counter implementation. A production implementation must bind these
//! operations to independently protected platform state. The explicit
//! unavailable implementations fail closed until that platform exists.
//!
//! The ML-DSA generation envelope now signs a rollback index and the
//! development selector checks candidates against this floor interface. No
//! qualified platform adapter exists, so production update/boot metadata still
//! cannot use this scaffold or claim anti-rollback enforcement.

use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationReference {
    /// Monotonic rollback index bound by the signed generation statement.
    pub rollback_index: u64,
    pub generation_id: String,
    pub artifact_sha256: String,
    /// Platform boot-entry identifier, not an arbitrary path.
    pub boot_entry_id: String,
}

impl GenerationReference {
    /// Reject a generation that is below the protected floor or changes the
    /// generation/digest identity at the same floor index.
    pub fn validate_against_floor(
        &self,
        floor: &RollbackFloorState,
    ) -> Result<(), PlatformUpdateError> {
        floor.validate()?;
        self.validate()?;
        if self.rollback_index < floor.rollback_index
            || (self.rollback_index == floor.rollback_index && !self.matches_floor(floor))
        {
            return Err(PlatformUpdateError::RollbackDenied);
        }
        Ok(())
    }

    pub(crate) fn validate(&self) -> Result<(), PlatformUpdateError> {
        if self.rollback_index == 0
            || !valid_token(&self.generation_id)
            || !valid_token(&self.boot_entry_id)
            || self.artifact_sha256.len() != 64
            || !self
                .artifact_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(PlatformUpdateError::InvalidIdentity);
        }
        Ok(())
    }

    fn matches_floor(&self, floor: &RollbackFloorState) -> bool {
        self.rollback_index == floor.rollback_index
            && self.generation_id == floor.generation_id
            && self
                .artifact_sha256
                .eq_ignore_ascii_case(&floor.artifact_sha256)
    }
}

/// Protected floor state. Its identity binds the counter to the generation
/// accepted at that floor; same-index replacement with another digest is not
/// considered equivalent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackFloorState {
    pub rollback_index: u64,
    pub generation_id: String,
    pub artifact_sha256: String,
}

impl RollbackFloorState {
    pub(crate) fn validate(&self) -> Result<(), PlatformUpdateError> {
        if self.rollback_index == 0
            || !valid_token(&self.generation_id)
            || self.artifact_sha256.len() != 64
            || !self
                .artifact_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(PlatformUpdateError::InvalidIdentity);
        }
        Ok(())
    }
}

/// The complete boot-entry set that one platform transaction publishes.
/// During a trial, `active` remains the fallback and `trial_one_shot` selects
/// `trial` for one attempt. Every entry is checked against the protected floor
/// because any one of them may be selected by the platform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootMetadataState {
    pub active: GenerationReference,
    pub trial: Option<GenerationReference>,
    pub recovery: GenerationReference,
    pub trial_one_shot: bool,
}

impl BootMetadataState {
    pub(crate) fn validate(&self, floor: &RollbackFloorState) -> Result<(), PlatformUpdateError> {
        floor.validate()?;
        self.active.validate()?;
        self.recovery.validate()?;
        if self.trial_one_shot && self.trial.is_none() {
            return Err(PlatformUpdateError::InvalidMetadata);
        }
        for candidate in [&self.active, &self.recovery]
            .into_iter()
            .chain(self.trial.iter())
        {
            candidate.validate()?;
            candidate.validate_against_floor(floor)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootMetadataSnapshot {
    pub revision: u64,
    pub state: BootMetadataState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootMetadataTransactionId(pub String);

impl BootMetadataTransactionId {
    fn validate(&self) -> Result<(), PlatformUpdateError> {
        if !valid_token(&self.0) {
            return Err(PlatformUpdateError::InvalidTransaction);
        }
        Ok(())
    }
}

/// Outcome returned by a platform boot-metadata commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BootMetadataCommit {
    Committed,
    #[default]
    NotCommitted,
    OutcomeUnknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackFloorAdvance {
    Advanced,
    NotAdvanced,
    OutcomeUnknown,
}

/// Independently protected monotonic rollback floor.
///
/// Implementations MUST serialize `compare_and_advance` with boot-metadata
/// commits across processes and power loss. The operation compares the full
/// current metadata snapshot with `expected_metadata`, validates every
/// selectable entry against `next`, and advances the floor as one ordered
/// operation. Thus a metadata commit before this operation is included in its
/// safety check; a commit after it must observe the new floor and reject any
/// entry below it. If an adapter cannot provide this shared ordering it MUST
/// return `Unavailable`. A file, journal, environment variable, or emulated
/// QEMU variable does not satisfy this contract.
pub trait ProtectedRollbackFloor {
    fn read_floor(&mut self) -> Result<RollbackFloorState, PlatformUpdateError>;

    fn compare_and_advance(
        &mut self,
        expected: &RollbackFloorState,
        next: &RollbackFloorState,
        expected_metadata: &BootMetadataSnapshot,
    ) -> Result<RollbackFloorAdvance, PlatformUpdateError>;
}

/// Atomic platform boot-entry transaction.
///
/// `stage` MUST leave current boot selection unchanged. The staged transaction
/// binds `expected_floor`; `commit` MUST atomically confirm that protected
/// floor is still current before publishing the proposed metadata. It MUST
/// publish atomically or report uncertainty. `inspect` MUST return the
/// currently selected entry set after restart so callers can reconcile an
/// uncertain commit; callers must not blindly retry an unknown commit. A
/// returned error from `commit` means the backend knows no commit occurred;
/// indeterminate outcomes must use `BootMetadataCommit::OutcomeUnknown`.
/// `commit` must use the same serialization domain as
/// [`ProtectedRollbackFloor::compare_and_advance`]: once a floor advance wins,
/// a transaction staged against the old floor cannot publish.
pub trait BootMetadataTransactions {
    fn inspect(&mut self) -> Result<BootMetadataSnapshot, PlatformUpdateError>;

    fn stage(
        &mut self,
        expected_revision: u64,
        expected_floor: &RollbackFloorState,
        next: &BootMetadataState,
    ) -> Result<BootMetadataTransactionId, PlatformUpdateError>;

    fn commit(
        &mut self,
        transaction: &BootMetadataTransactionId,
    ) -> Result<BootMetadataCommit, PlatformUpdateError>;
}

/// Validate, stage, and reconcile a boot-entry update under the currently
/// protected floor. This does not advance the floor; that requires a separate
/// caller decision after trusted trial appraisal.
pub fn commit_boot_metadata(
    floor: &mut impl ProtectedRollbackFloor,
    metadata: &mut impl BootMetadataTransactions,
    expected: &BootMetadataSnapshot,
    next: &BootMetadataState,
) -> Result<BootMetadataSnapshot, PlatformUpdateError> {
    let observed = metadata.inspect()?;
    if &observed != expected {
        return Err(PlatformUpdateError::StaleMetadata);
    }
    let current_floor = floor.read_floor()?;
    next.validate(&current_floor)?;
    let transaction = metadata.stage(expected.revision, &current_floor, next)?;
    transaction.validate()?;
    let reported = metadata.commit(&transaction)?;
    let after = metadata
        .inspect()
        .map_err(|_| PlatformUpdateError::CommitOutcomeUnknown)?;
    if after.revision > expected.revision && &after.state == next {
        return Ok(after);
    }
    if after == *expected && reported != BootMetadataCommit::Committed {
        return Err(PlatformUpdateError::CommitNotApplied);
    }
    Err(PlatformUpdateError::CommitOutcomeUnknown)
}

/// Advance the protected floor only when the complete boot metadata set is
/// safe at the proposed floor. The backend must atomically recheck
/// `expected_metadata` and serialize this operation with metadata commits, as
/// specified by [`ProtectedRollbackFloor`].
///
/// The caller is responsible for invoking this only after trusted health
/// appraisal has approved the exact generation. This function enforces
/// identity binding, strict monotonic increase, stale-write rejection, and
/// readback; it cannot make an unprotected implementation trustworthy.
pub fn advance_rollback_floor(
    floor: &mut impl ProtectedRollbackFloor,
    expected_metadata: &BootMetadataSnapshot,
    expected: &RollbackFloorState,
    next: &RollbackFloorState,
) -> Result<(), PlatformUpdateError> {
    expected.validate()?;
    next.validate()?;
    if next.rollback_index <= expected.rollback_index {
        return Err(PlatformUpdateError::NonIncreasingFloor);
    }
    expected_metadata.state.validate(next)?;
    let observed = floor.read_floor()?;
    if &observed != expected {
        return Err(PlatformUpdateError::StaleFloor);
    }
    let reported = floor.compare_and_advance(expected, next, expected_metadata);
    let observed = floor
        .read_floor()
        .map_err(|_| PlatformUpdateError::FloorOutcomeUnknown)?;
    if observed == *next {
        return Ok(());
    }
    if observed == *expected {
        return match reported {
            Ok(RollbackFloorAdvance::NotAdvanced) => Err(PlatformUpdateError::FloorNotAdvanced),
            Err(error) => Err(error),
            Ok(RollbackFloorAdvance::Advanced | RollbackFloorAdvance::OutcomeUnknown) => {
                Err(PlatformUpdateError::FloorOutcomeUnknown)
            }
        };
    }
    Err(PlatformUpdateError::FloorOutcomeUnknown)
}

/// Explicit production fallback while no platform-backed implementation is
/// available. It never reads, stages, commits, or advances software state.
#[derive(Debug, Default)]
pub struct UnavailablePlatformRollbackFloor;

impl ProtectedRollbackFloor for UnavailablePlatformRollbackFloor {
    fn read_floor(&mut self) -> Result<RollbackFloorState, PlatformUpdateError> {
        Err(PlatformUpdateError::Unavailable)
    }

    fn compare_and_advance(
        &mut self,
        _expected: &RollbackFloorState,
        _next: &RollbackFloorState,
        _expected_metadata: &BootMetadataSnapshot,
    ) -> Result<RollbackFloorAdvance, PlatformUpdateError> {
        Err(PlatformUpdateError::Unavailable)
    }
}

/// Explicit production fallback while no qualified boot metadata adapter is
/// available. It cannot change the loader state.
#[derive(Debug, Default)]
pub struct UnavailableBootMetadata;

impl BootMetadataTransactions for UnavailableBootMetadata {
    fn inspect(&mut self) -> Result<BootMetadataSnapshot, PlatformUpdateError> {
        Err(PlatformUpdateError::Unavailable)
    }

    fn stage(
        &mut self,
        _expected_revision: u64,
        _expected_floor: &RollbackFloorState,
        _next: &BootMetadataState,
    ) -> Result<BootMetadataTransactionId, PlatformUpdateError> {
        Err(PlatformUpdateError::Unavailable)
    }

    fn commit(
        &mut self,
        _transaction: &BootMetadataTransactionId,
    ) -> Result<BootMetadataCommit, PlatformUpdateError> {
        Err(PlatformUpdateError::Unavailable)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlatformUpdateError {
    Unavailable,
    InvalidIdentity,
    InvalidMetadata,
    InvalidTransaction,
    RollbackDenied,
    NonIncreasingFloor,
    StaleFloor,
    StaleMetadata,
    CommitNotApplied,
    CommitOutcomeUnknown,
    FloorNotAdvanced,
    FloorOutcomeUnknown,
    BackendRejected,
}

impl fmt::Display for PlatformUpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => write!(f, "platform update authority is unavailable"),
            Self::InvalidIdentity => write!(f, "boot generation identity is invalid"),
            Self::InvalidMetadata => write!(f, "boot metadata proposal is invalid"),
            Self::InvalidTransaction => write!(f, "boot metadata transaction ID is invalid"),
            Self::RollbackDenied => write!(f, "boot metadata would permit rollback"),
            Self::NonIncreasingFloor => write!(f, "rollback floor must increase"),
            Self::StaleFloor => write!(f, "protected rollback floor changed"),
            Self::StaleMetadata => write!(f, "boot metadata revision changed"),
            Self::CommitNotApplied => write!(f, "boot metadata transaction was not committed"),
            Self::CommitOutcomeUnknown => write!(f, "boot metadata commit outcome is unknown"),
            Self::FloorNotAdvanced => write!(f, "rollback floor was not advanced"),
            Self::FloorOutcomeUnknown => write!(f, "rollback floor advance outcome is unknown"),
            Self::BackendRejected => write!(f, "platform update operation was rejected"),
        }
    }
}

impl std::error::Error for PlatformUpdateError {}

fn valid_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct FakeFloor {
        state: Option<RollbackFloorState>,
        metadata: Option<BootMetadataSnapshot>,
        fail_read: bool,
        overwrite_with: Option<RollbackFloorState>,
    }

    impl ProtectedRollbackFloor for FakeFloor {
        fn read_floor(&mut self) -> Result<RollbackFloorState, PlatformUpdateError> {
            if self.fail_read {
                return Err(PlatformUpdateError::Unavailable);
            }
            self.state.clone().ok_or(PlatformUpdateError::Unavailable)
        }

        fn compare_and_advance(
            &mut self,
            expected: &RollbackFloorState,
            next: &RollbackFloorState,
            expected_metadata: &BootMetadataSnapshot,
        ) -> Result<RollbackFloorAdvance, PlatformUpdateError> {
            if self.state.as_ref() != Some(expected) {
                return Err(PlatformUpdateError::StaleFloor);
            }
            if self.metadata.as_ref() != Some(expected_metadata) {
                return Err(PlatformUpdateError::StaleMetadata);
            }
            expected_metadata.state.validate(next)?;
            self.state = Some(self.overwrite_with.take().unwrap_or_else(|| next.clone()));
            Ok(RollbackFloorAdvance::Advanced)
        }
    }

    #[derive(Default)]
    struct FakeMetadata {
        snapshot: Option<BootMetadataSnapshot>,
        staged: Option<BootMetadataState>,
        next_commit: BootMetadataCommit,
        stage_calls: usize,
        apply_before_unknown: bool,
        current_floor: Option<RollbackFloorState>,
        fail_inspect_after_stage: bool,
        staged_floor: Option<RollbackFloorState>,
        advance_floor_before_commit: Option<RollbackFloorState>,
    }

    impl BootMetadataTransactions for FakeMetadata {
        fn inspect(&mut self) -> Result<BootMetadataSnapshot, PlatformUpdateError> {
            if self.fail_inspect_after_stage && self.stage_calls > 0 {
                return Err(PlatformUpdateError::Unavailable);
            }
            self.snapshot
                .clone()
                .ok_or(PlatformUpdateError::Unavailable)
        }

        fn stage(
            &mut self,
            expected_revision: u64,
            expected_floor: &RollbackFloorState,
            next: &BootMetadataState,
        ) -> Result<BootMetadataTransactionId, PlatformUpdateError> {
            if self.snapshot.as_ref().map(|snapshot| snapshot.revision) != Some(expected_revision) {
                return Err(PlatformUpdateError::StaleMetadata);
            }
            if self.current_floor.as_ref() != Some(expected_floor) {
                return Err(PlatformUpdateError::StaleFloor);
            }
            self.stage_calls += 1;
            self.staged_floor = Some(expected_floor.clone());
            self.staged = Some(next.clone());
            Ok(BootMetadataTransactionId("tx-1".into()))
        }

        fn commit(
            &mut self,
            transaction: &BootMetadataTransactionId,
        ) -> Result<BootMetadataCommit, PlatformUpdateError> {
            transaction.validate()?;
            if let Some(next_floor) = self.advance_floor_before_commit.take() {
                self.current_floor = Some(next_floor);
            }
            if self.current_floor != self.staged_floor {
                return Err(PlatformUpdateError::StaleFloor);
            }
            if self.next_commit == BootMetadataCommit::Committed || self.apply_before_unknown {
                let state = self
                    .staged
                    .take()
                    .ok_or(PlatformUpdateError::InvalidTransaction)?;
                let current = self
                    .snapshot
                    .as_mut()
                    .ok_or(PlatformUpdateError::Unavailable)?;
                current.revision += 1;
                current.state = state;
            }
            Ok(self.next_commit)
        }
    }

    fn generation(index: u64, id: &str, digest_byte: char) -> GenerationReference {
        GenerationReference {
            rollback_index: index,
            generation_id: id.into(),
            artifact_sha256: digest_byte.to_string().repeat(64),
            boot_entry_id: format!("{id}.efi"),
        }
    }

    fn floor(generation: GenerationReference) -> RollbackFloorState {
        RollbackFloorState {
            rollback_index: generation.rollback_index,
            generation_id: generation.generation_id,
            artifact_sha256: generation.artifact_sha256,
        }
    }

    #[test]
    fn catalog_trial_restarts_after_selector_commit_and_rejects_reversed_decisions() {
        use crate::ozmapack_ab::{finish_trial, Appraisal};
        let a = generation(1, "a", 'a');
        let b = generation(2, "b", 'b');
        let old = floor(a.clone());
        let prior = BootMetadataSnapshot {
            revision: 1,
            state: BootMetadataState {
                active: a.clone(),
                trial: Some(b.clone()),
                trial_one_shot: false,
                recovery: generation(3, "rescue", 'c'),
            },
        };
        for decision in [Appraisal::Accept, Appraisal::Reject] {
            let mut metadata = FakeMetadata {
                snapshot: Some(prior.clone()),
                current_floor: Some(old.clone()),
                next_commit: BootMetadataCommit::Committed,
                fail_inspect_after_stage: true,
                ..Default::default()
            };
            let mut protected = FakeFloor {
                state: Some(old.clone()),
                ..Default::default()
            };
            assert_eq!(
                finish_trial(&mut metadata, &mut protected, &prior, &old, decision),
                Err(PlatformUpdateError::CommitOutcomeUnknown)
            );
            assert_eq!(protected.read_floor().unwrap(), old);
            metadata.fail_inspect_after_stage = false;
            protected.metadata = metadata.snapshot.clone();
            let (observed, current) =
                finish_trial(&mut metadata, &mut protected, &prior, &old, decision).unwrap();
            assert_eq!(
                observed.state.active,
                if decision == Appraisal::Accept {
                    b.clone()
                } else {
                    a.clone()
                }
            );
            assert_eq!(current, floor(observed.state.active.clone()));
            assert!(finish_trial(&mut metadata, &mut protected, &prior, &old, decision).is_ok());
            let opposite = if decision == Appraisal::Accept {
                Appraisal::Reject
            } else {
                Appraisal::Accept
            };
            assert!(finish_trial(&mut metadata, &mut protected, &prior, &old, opposite).is_err());
            assert_eq!(metadata.stage_calls, 1);
            let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
            let packet = [b"ozma-core-readback-v1\0".as_slice(), &[5; 32], &[9; 32]].concat();
            let reply = crate::ozmapack_ab::signed_catalog_readback(
                &mut metadata,
                &mut protected,
                &[5; 32],
                &prior,
                &old,
                &packet,
                &key,
            )
            .unwrap();
            let sig = ed25519_dalek::Signature::from_slice(&reply[..64]).unwrap();
            key.verifying_key()
                .verify_strict(&[packet.as_slice(), &reply[64..]].concat(), &sig)
                .unwrap();
            assert!(crate::ozmapack_ab::signed_catalog_readback(
                &mut metadata,
                &mut protected,
                &[6; 32],
                &prior,
                &old,
                &packet,
                &key
            )
            .is_err());
        }
    }

    fn metadata_state(
        active: GenerationReference,
        trial: Option<GenerationReference>,
        recovery: GenerationReference,
        trial_one_shot: bool,
    ) -> BootMetadataState {
        BootMetadataState {
            active,
            trial,
            recovery,
            trial_one_shot,
        }
    }

    #[test]
    fn unavailable_production_authorities_fail_closed_before_staging() {
        let active = generation(4, "generation-a", 'a');
        let expected = BootMetadataSnapshot {
            revision: 1,
            state: metadata_state(active.clone(), None, active.clone(), false),
        };
        let next = expected.state.clone();
        let mut no_floor = UnavailablePlatformRollbackFloor;
        let mut fake_metadata = FakeMetadata {
            snapshot: Some(expected.clone()),
            current_floor: None,
            ..FakeMetadata::default()
        };
        assert_eq!(
            commit_boot_metadata(&mut no_floor, &mut fake_metadata, &expected, &next),
            Err(PlatformUpdateError::Unavailable)
        );
        assert_eq!(fake_metadata.stage_calls, 0);

        let mut no_metadata = UnavailableBootMetadata;
        let mut fake_floor = FakeFloor {
            state: Some(floor(active.clone())),
            ..FakeFloor::default()
        };
        assert_eq!(
            commit_boot_metadata(&mut fake_floor, &mut no_metadata, &expected, &next),
            Err(PlatformUpdateError::Unavailable)
        );
    }

    #[test]
    fn rollback_candidate_is_denied_before_metadata_stage() {
        let accepted = generation(8, "generation-current", 'a');
        let stale = generation(7, "generation-old", 'b');
        let floor_state = floor(accepted.clone());
        let expected = BootMetadataSnapshot {
            revision: 10,
            state: metadata_state(accepted.clone(), None, accepted, false),
        };
        let proposed = metadata_state(stale.clone(), Some(stale.clone()), stale, true);
        let mut platform_floor = FakeFloor {
            state: Some(floor_state.clone()),
            ..FakeFloor::default()
        };
        let mut metadata = FakeMetadata {
            snapshot: Some(expected.clone()),
            current_floor: Some(floor_state.clone()),
            ..FakeMetadata::default()
        };
        assert_eq!(
            commit_boot_metadata(&mut platform_floor, &mut metadata, &expected, &proposed),
            Err(PlatformUpdateError::RollbackDenied)
        );
        assert_eq!(metadata.stage_calls, 0);
    }

    #[test]
    fn metadata_transaction_rejects_floor_change_between_read_and_commit() {
        let prior = generation(1, "generation-a", 'a');
        let accepted = generation(2, "generation-b", 'b');
        let expected = BootMetadataSnapshot {
            revision: 2,
            state: metadata_state(prior.clone(), None, prior.clone(), false),
        };
        let proposed = metadata_state(accepted.clone(), None, accepted.clone(), false);
        let mut platform_floor = FakeFloor {
            state: Some(floor(prior.clone())),
            ..FakeFloor::default()
        };
        // Simulate another platform owner advancing the protected floor after
        // the coordinator's read but before its metadata transaction commits.
        let mut metadata = FakeMetadata {
            snapshot: Some(expected.clone()),
            current_floor: Some(floor(accepted.clone())),
            ..FakeMetadata::default()
        };
        assert_eq!(
            commit_boot_metadata(&mut platform_floor, &mut metadata, &expected, &proposed),
            Err(PlatformUpdateError::StaleFloor)
        );
        assert_eq!(metadata.stage_calls, 0);

        let mut floor_changes_during_stage = FakeMetadata {
            snapshot: Some(expected.clone()),
            current_floor: Some(floor(prior.clone())),
            advance_floor_before_commit: Some(floor(accepted.clone())),
            next_commit: BootMetadataCommit::Committed,
            ..FakeMetadata::default()
        };
        // This fake's initial floor agrees during stage, then it advances
        // before commit. The transaction must reject before publishing.
        let mut stale_floor_reader = FakeFloor {
            state: Some(floor(prior)),
            ..FakeFloor::default()
        };
        assert_eq!(
            commit_boot_metadata(
                &mut stale_floor_reader,
                &mut floor_changes_during_stage,
                &expected,
                &proposed
            ),
            Err(PlatformUpdateError::StaleFloor)
        );
        assert_eq!(floor_changes_during_stage.snapshot, Some(expected));
    }

    #[test]
    fn unknown_metadata_commit_is_reconciled_by_inspecting_platform_state() {
        let active = generation(3, "generation-a", 'a');
        let trial = generation(4, "generation-b", 'b');
        let expected = BootMetadataSnapshot {
            revision: 3,
            state: metadata_state(active.clone(), None, active.clone(), false),
        };
        let proposed = metadata_state(active.clone(), Some(trial), active.clone(), true);
        let mut metadata = FakeMetadata {
            snapshot: Some(expected.clone()),
            current_floor: Some(floor(active.clone())),
            next_commit: BootMetadataCommit::OutcomeUnknown,
            apply_before_unknown: false,
            ..FakeMetadata::default()
        };
        let mut platform_floor = FakeFloor {
            state: Some(floor(active.clone())),
            ..FakeFloor::default()
        };
        assert_eq!(
            commit_boot_metadata(&mut platform_floor, &mut metadata, &expected, &proposed),
            Err(PlatformUpdateError::CommitNotApplied)
        );

        let mut metadata_applied = FakeMetadata {
            snapshot: Some(expected.clone()),
            current_floor: Some(floor(active)),
            next_commit: BootMetadataCommit::OutcomeUnknown,
            apply_before_unknown: true,
            ..FakeMetadata::default()
        };
        assert_eq!(
            commit_boot_metadata(
                &mut platform_floor,
                &mut metadata_applied,
                &expected,
                &proposed
            ),
            Ok(BootMetadataSnapshot {
                revision: 4,
                state: proposed.clone()
            })
        );

        let mut unreconcilable = FakeMetadata {
            snapshot: Some(expected.clone()),
            current_floor: Some(floor(generation(3, "generation-a", 'a'))),
            next_commit: BootMetadataCommit::OutcomeUnknown,
            apply_before_unknown: true,
            fail_inspect_after_stage: true,
            ..FakeMetadata::default()
        };
        assert_eq!(
            commit_boot_metadata(
                &mut platform_floor,
                &mut unreconcilable,
                &expected,
                &proposed
            ),
            Err(PlatformUpdateError::CommitOutcomeUnknown)
        );
    }

    #[test]
    fn floor_advancement_is_strict_and_readback_bound() {
        let old = floor(generation(1, "generation-a", 'a'));
        let same_index_other = floor(generation(1, "generation-b", 'b'));
        let newer = floor(generation(2, "generation-b", 'b'));
        let next_generation = generation(2, "generation-b", 'b');
        let metadata = BootMetadataSnapshot {
            revision: 2,
            state: metadata_state(next_generation.clone(), None, next_generation, false),
        };
        let mut fake = FakeFloor {
            state: Some(old.clone()),
            metadata: Some(metadata.clone()),
            ..FakeFloor::default()
        };
        assert_eq!(
            advance_rollback_floor(&mut fake, &metadata, &old, &same_index_other),
            Err(PlatformUpdateError::NonIncreasingFloor)
        );
        assert_eq!(
            advance_rollback_floor(&mut fake, &metadata, &old, &newer),
            Ok(())
        );
        assert_eq!(fake.state, Some(newer.clone()));

        let mut corrupted_readback = FakeFloor {
            state: Some(old.clone()),
            metadata: Some(metadata.clone()),
            overwrite_with: Some(same_index_other),
            ..FakeFloor::default()
        };
        assert_eq!(
            advance_rollback_floor(&mut corrupted_readback, &metadata, &old, &newer),
            Err(PlatformUpdateError::FloorOutcomeUnknown)
        );
    }

    #[test]
    fn floor_advance_requires_every_boot_entry_safe_and_orders_metadata_races() {
        let old_generation = generation(1, "generation-a", 'a');
        let new_generation = generation(2, "generation-b", 'b');
        let old = floor(old_generation.clone());
        let next = floor(new_generation.clone());
        let safe_metadata = BootMetadataSnapshot {
            revision: 8,
            state: metadata_state(
                new_generation.clone(),
                Some(new_generation.clone()),
                new_generation.clone(),
                true,
            ),
        };
        let unsafe_metadata = BootMetadataSnapshot {
            revision: 7,
            state: metadata_state(old_generation.clone(), None, old_generation.clone(), false),
        };
        let mut floor_with_unsafe_metadata = FakeFloor {
            state: Some(old.clone()),
            metadata: Some(unsafe_metadata.clone()),
            ..FakeFloor::default()
        };
        assert_eq!(
            advance_rollback_floor(
                &mut floor_with_unsafe_metadata,
                &unsafe_metadata,
                &old,
                &next
            ),
            Err(PlatformUpdateError::RollbackDenied)
        );
        assert_eq!(floor_with_unsafe_metadata.state, Some(old.clone()));

        for unsafe_slot in ["active", "recovery", "trial"] {
            let mut state = metadata_state(
                new_generation.clone(),
                Some(new_generation.clone()),
                new_generation.clone(),
                true,
            );
            match unsafe_slot {
                "active" => state.active = old_generation.clone(),
                "recovery" => state.recovery = old_generation.clone(),
                "trial" => state.trial = Some(old_generation.clone()),
                _ => unreachable!(),
            }
            let candidate = BootMetadataSnapshot { revision: 7, state };
            let mut backend = FakeFloor {
                state: Some(old.clone()),
                metadata: Some(candidate.clone()),
                ..FakeFloor::default()
            };
            assert_eq!(
                advance_rollback_floor(&mut backend, &candidate, &old, &next),
                Err(PlatformUpdateError::RollbackDenied),
                "unsafe {unsafe_slot} entry must block floor advancement"
            );
            assert_eq!(backend.state, Some(old.clone()));
        }

        // A metadata commit that wins the shared serialization order changes
        // the revision. The floor operation must reject its stale snapshot.
        let mut metadata_changed = FakeFloor {
            state: Some(old.clone()),
            metadata: Some(BootMetadataSnapshot {
                revision: safe_metadata.revision + 1,
                ..safe_metadata.clone()
            }),
            ..FakeFloor::default()
        };
        assert_eq!(
            advance_rollback_floor(&mut metadata_changed, &safe_metadata, &old, &next),
            Err(PlatformUpdateError::StaleMetadata)
        );
        assert_eq!(metadata_changed.state, Some(old));
    }

    #[test]
    fn unavailable_floor_does_not_advance_any_state() {
        let old = floor(generation(1, "generation-a", 'a'));
        let next = floor(generation(2, "generation-b", 'b'));
        let mut unavailable = UnavailablePlatformRollbackFloor;
        assert_eq!(
            advance_rollback_floor(
                &mut unavailable,
                &BootMetadataSnapshot {
                    revision: 1,
                    state: metadata_state(
                        generation(2, "generation-b", 'b'),
                        None,
                        generation(2, "generation-b", 'b'),
                        false,
                    ),
                },
                &old,
                &next
            ),
            Err(PlatformUpdateError::Unavailable)
        );
    }
}
