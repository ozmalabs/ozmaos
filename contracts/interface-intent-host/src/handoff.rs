//! Candidate-only pure state model for snapshot-bound UI writer handoff.
//!
//! This module models eligibility and retirement ordering only. It has no
//! renderer, accessibility bridge, authority provider, or effect callback.

use crate::{HostSnapshot, SnapshotValidationError};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandoffError {
    InvalidSnapshot(SnapshotValidationError),
    StaleSnapshot,
    StaleAuthorityRevision,
    NotAuthorized,
    InvalidWriterId,
    InvalidInputBinding,
    UnsupportedInputCapability,
    TargetNotBound,
    StageAlreadyPending,
    NoStagedWriter,
    NoActiveWriter,
    RetirementPending,
    ActiveWriterStillEnabled,
    WrongRetiringWriter,
    StagedSnapshotChanged,
    StaleConfirmation,
    StaleDelta,
    DuplicateOrOutOfOrderDelta,
    InputNotBound,
    InputAlreadyHeld,
    ReleaseRequired,
    CounterExhausted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotUpdate {
    Unchanged,
    Invalidated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputUpdate {
    AcceptedByModel,
    Released,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriterToken {
    writer_id: String,
    snapshot_id: String,
    generation: u64,
    authority_revision: u64,
    activation: u64,
}

impl WriterToken {
    pub fn writer_id(&self) -> &str {
        &self.writer_id
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmationToken {
    writer: WriterToken,
    target_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaToken {
    writer: WriterToken,
    base_state_revision: String,
    sequence: u64,
}

#[derive(Debug, Clone, PartialEq)]
struct WriterState {
    token: WriterToken,
    input_targets: BTreeMap<String, String>,
    snapshot: HostSnapshot,
    last_delta_sequence: Option<u64>,
}

#[derive(Debug, Clone, PartialEq)]
struct StagedWriter {
    writer_id: String,
    input_targets: BTreeMap<String, String>,
    snapshot: HostSnapshot,
    authority_revision: u64,
}

/// In-memory model of one effect writer, its staged successor, and held input.
/// `check_confirmation` and `accept_delta` only update this model; neither
/// function calls or authorizes a real effect owner.
#[derive(Debug, Clone, PartialEq)]
pub struct SnapshotWriterHandoff {
    snapshot: HostSnapshot,
    authority_revision: u64,
    authorized: bool,
    active: Option<WriterState>,
    staged: Option<StagedWriter>,
    retiring: Option<WriterState>,
    next_activation: u64,
    held_inputs: BTreeSet<String>,
    release_required: BTreeSet<String>,
}

impl SnapshotWriterHandoff {
    pub fn new(
        snapshot: HostSnapshot,
        authority_revision: u64,
        authorized: bool,
    ) -> Result<Self, HandoffError> {
        snapshot.validate().map_err(HandoffError::InvalidSnapshot)?;
        Ok(Self {
            snapshot,
            authority_revision,
            authorized,
            active: None,
            staged: None,
            retiring: None,
            next_activation: 1,
            held_inputs: BTreeSet::new(),
            release_required: BTreeSet::new(),
        })
    }

    /// Any payload change invalidates active and staged bindings. This is
    /// deliberately conservative: snapshot equality includes topology,
    /// capability, state, audience/mode, policy/preference, resources and
    /// provenance extensions. A generation rollback also invalidates before
    /// it is rejected, leaving the last accepted snapshot as the head.
    pub fn observe_snapshot(
        &mut self,
        snapshot: HostSnapshot,
    ) -> Result<SnapshotUpdate, HandoffError> {
        snapshot.validate().map_err(HandoffError::InvalidSnapshot)?;
        if snapshot.generation < self.snapshot.generation {
            self.invalidate_bindings();
            return Err(HandoffError::StaleSnapshot);
        }
        if snapshot == self.snapshot {
            return Ok(SnapshotUpdate::Unchanged);
        }
        self.invalidate_bindings();
        self.snapshot = snapshot;
        Ok(SnapshotUpdate::Invalidated)
    }

    /// Authority is external to the host snapshot. Any revision or permission
    /// change immediately invalidates bindings; a later grant requires a new
    /// stage and cannot revive the previous writer or confirmations.
    pub fn observe_authority(
        &mut self,
        revision: u64,
        authorized: bool,
    ) -> Result<SnapshotUpdate, HandoffError> {
        if revision < self.authority_revision {
            self.invalidate_bindings();
            return Err(HandoffError::StaleAuthorityRevision);
        }
        if revision == self.authority_revision && authorized == self.authorized {
            return Ok(SnapshotUpdate::Unchanged);
        }
        self.invalidate_bindings();
        self.authority_revision = revision;
        self.authorized = authorized;
        Ok(SnapshotUpdate::Invalidated)
    }

    /// Stage a successor against the exact currently observed snapshot and
    /// authority revision. Stage is preparation only; it cannot enable input.
    pub fn stage_successor(
        &mut self,
        writer_id: impl Into<String>,
        snapshot_id: &str,
        generation: u64,
        authority_revision: u64,
        input_targets: BTreeMap<String, String>,
    ) -> Result<(), HandoffError> {
        if !self.authorized {
            return Err(HandoffError::NotAuthorized);
        }
        if snapshot_id != self.snapshot.snapshot_id
            || generation != self.snapshot.generation
            || authority_revision != self.authority_revision
        {
            return Err(HandoffError::StagedSnapshotChanged);
        }
        if self.staged.is_some() {
            return Err(HandoffError::StageAlreadyPending);
        }
        let writer_id = writer_id.into();
        if !valid_id(&writer_id) {
            return Err(HandoffError::InvalidWriterId);
        }
        if input_targets
            .iter()
            .any(|(input, target)| !valid_id(input) || !valid_id(target))
        {
            return Err(HandoffError::InvalidInputBinding);
        }
        if input_targets
            .keys()
            .any(|input| !self.snapshot.capabilities.input.contains(input))
        {
            return Err(HandoffError::UnsupportedInputCapability);
        }

        let prior_map = self
            .active
            .as_ref()
            .or(self.retiring.as_ref())
            .map(|writer| &writer.input_targets);
        if let Some(prior_map) = prior_map {
            for input in &self.held_inputs {
                if prior_map.get(input) != input_targets.get(input) {
                    self.release_required.insert(input.clone());
                }
            }
        }
        self.staged = Some(StagedWriter {
            writer_id,
            input_targets,
            snapshot: self.snapshot.clone(),
            authority_revision: self.authority_revision,
        });
        Ok(())
    }

    /// Remove the current writer from eligibility and require an explicit
    /// retirement acknowledgement before a staged successor can activate.
    pub fn retire_active(&mut self) -> Result<(), HandoffError> {
        let writer = self.active.take().ok_or(HandoffError::NoActiveWriter)?;
        self.release_held_inputs();
        self.retiring = Some(writer);
        Ok(())
    }

    pub fn acknowledge_retirement(&mut self, writer_id: &str) -> Result<(), HandoffError> {
        match self.retiring.as_ref() {
            Some(writer) if writer.token.writer_id == writer_id => {
                self.retiring = None;
                Ok(())
            }
            Some(_) => Err(HandoffError::WrongRetiringWriter),
            None => Err(HandoffError::NoActiveWriter),
        }
    }

    /// Activate only after the old writer is retired and the staged snapshot
    /// still exactly matches the current host and authority state.
    pub fn activate_staged(&mut self) -> Result<WriterToken, HandoffError> {
        if !self.authorized {
            return Err(HandoffError::NotAuthorized);
        }
        if self.active.is_some() {
            return Err(HandoffError::ActiveWriterStillEnabled);
        }
        if self.retiring.is_some() {
            return Err(HandoffError::RetirementPending);
        }
        let staged = self.staged.as_ref().ok_or(HandoffError::NoStagedWriter)?;
        if staged.snapshot != self.snapshot
            || staged.snapshot.generation != self.snapshot.generation
            || staged.authority_revision != self.authority_revision
        {
            self.staged = None;
            return Err(HandoffError::StagedSnapshotChanged);
        }
        let activation = self.next_activation;
        self.next_activation = activation
            .checked_add(1)
            .ok_or(HandoffError::CounterExhausted)?;
        let staged = self.staged.take().expect("checked above");
        let token = WriterToken {
            writer_id: staged.writer_id,
            snapshot_id: staged.snapshot.snapshot_id.clone(),
            generation: staged.snapshot.generation,
            authority_revision: staged.authority_revision,
            activation,
        };
        self.active = Some(WriterState {
            token: token.clone(),
            input_targets: staged.input_targets,
            snapshot: staged.snapshot,
            last_delta_sequence: None,
        });
        Ok(token)
    }

    pub fn confirmation_for(
        &self,
        target_id: impl Into<String>,
    ) -> Result<ConfirmationToken, HandoffError> {
        let target_id = target_id.into();
        if !valid_id(&target_id) {
            return Err(HandoffError::InvalidInputBinding);
        }
        let writer = self.active.as_ref().ok_or(HandoffError::NoActiveWriter)?;
        if !writer
            .input_targets
            .values()
            .any(|target| target == &target_id)
        {
            return Err(HandoffError::TargetNotBound);
        }
        Ok(ConfirmationToken {
            writer: writer.token.clone(),
            target_id,
        })
    }

    /// Validate a confirmation against the current owner binding. No effect
    /// call occurs here; this returns only a model decision.
    pub fn check_confirmation(&self, confirmation: &ConfirmationToken) -> Result<(), HandoffError> {
        if !self.authorized {
            return Err(HandoffError::NotAuthorized);
        }
        if self.active.as_ref().is_some_and(|active| {
            active.token == confirmation.writer
                && active.snapshot == self.snapshot
                && active.token.snapshot_id == self.snapshot.snapshot_id
                && active.token.generation == self.snapshot.generation
                && active.token.authority_revision == self.authority_revision
        }) {
            Ok(())
        } else {
            Err(HandoffError::StaleConfirmation)
        }
    }

    pub fn delta_for(&self, sequence: u64) -> Result<DeltaToken, HandoffError> {
        let writer = self.active.as_ref().ok_or(HandoffError::NoActiveWriter)?;
        Ok(DeltaToken {
            writer: writer.token.clone(),
            base_state_revision: writer.snapshot.state_revision.clone(),
            sequence,
        })
    }

    /// Accept a delta in the model only when its base revision, active writer,
    /// and sequence remain current. No UI or application effect is invoked.
    pub fn accept_delta(&mut self, delta: &DeltaToken) -> Result<(), HandoffError> {
        if !self.authorized {
            return Err(HandoffError::NotAuthorized);
        }
        let Some(active) = self.active.as_mut() else {
            return Err(HandoffError::StaleDelta);
        };
        if active.token != delta.writer
            || active.snapshot != self.snapshot
            || delta.base_state_revision != self.snapshot.state_revision
            || active.token.snapshot_id != self.snapshot.snapshot_id
            || active.token.generation != self.snapshot.generation
            || active.token.authority_revision != self.authority_revision
        {
            return Err(HandoffError::StaleDelta);
        }
        if active
            .last_delta_sequence
            .is_some_and(|last| delta.sequence <= last)
        {
            return Err(HandoffError::DuplicateOrOutOfOrderDelta);
        }
        active.last_delta_sequence = Some(delta.sequence);
        Ok(())
    }

    pub fn input_down(&mut self, input_id: &str) -> Result<InputUpdate, HandoffError> {
        let active = self.active.as_ref().ok_or(HandoffError::NoActiveWriter)?;
        if !active.input_targets.contains_key(input_id) {
            return Err(HandoffError::InputNotBound);
        }
        if self.release_required.contains(input_id) {
            return Err(HandoffError::ReleaseRequired);
        }
        if !self.held_inputs.insert(input_id.to_owned()) {
            return Err(HandoffError::InputAlreadyHeld);
        }
        Ok(InputUpdate::AcceptedByModel)
    }

    pub fn input_up(&mut self, input_id: &str) -> Result<InputUpdate, HandoffError> {
        if !self.held_inputs.remove(input_id) {
            return Err(HandoffError::InputNotBound);
        }
        self.release_required.remove(input_id);
        Ok(InputUpdate::Released)
    }

    pub fn active_writer_id(&self) -> Option<&str> {
        self.active
            .as_ref()
            .map(|writer| writer.token.writer_id.as_str())
    }

    pub fn retiring_writer_id(&self) -> Option<&str> {
        self.retiring
            .as_ref()
            .map(|writer| writer.token.writer_id.as_str())
    }

    pub fn staged_writer_id(&self) -> Option<&str> {
        self.staged.as_ref().map(|writer| writer.writer_id.as_str())
    }

    fn invalidate_bindings(&mut self) {
        if let Some(active) = self.active.take() {
            self.retiring = Some(active);
        }
        self.staged = None;
        self.release_held_inputs();
    }

    fn release_held_inputs(&mut self) {
        self.release_required
            .extend(self.held_inputs.iter().cloned());
    }
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.chars().any(|character| !character.is_whitespace())
        && !value
            .chars()
            .any(|character| ('\u{0000}'..='\u{001f}').contains(&character))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    const HANDOFF_VECTOR: &str =
        include_str!("../../../docs/test-vectors/interface-writer-handoff-v1.json");

    #[derive(Debug, Deserialize)]
    struct HandoffFixture {
        schema: String,
        initial_snapshot: HostSnapshot,
        successor_snapshot: HostSnapshot,
        initial_authority_revision: u64,
        successor_authority_revision: u64,
        initial_input_targets: BTreeMap<String, String>,
        successor_input_targets: BTreeMap<String, String>,
        steps: Vec<String>,
        expected: HandoffExpected,
    }

    #[derive(Debug, Deserialize)]
    struct HandoffExpected {
        snapshot_change: String,
        active_writer_after_change: Option<String>,
        retiring_writer_after_change: String,
        old_confirmation: String,
        old_delta: String,
        activation_before_retirement_ack: String,
        active_writer_after_ack: String,
        held_pointer_before_release: String,
        pointer_after_release: String,
    }

    fn fixture() -> HandoffFixture {
        serde_json::from_str(HANDOFF_VECTOR).unwrap()
    }

    fn activate_initial(fixture: &HandoffFixture) -> SnapshotWriterHandoff {
        let mut model = SnapshotWriterHandoff::new(
            fixture.initial_snapshot.clone(),
            fixture.initial_authority_revision,
            true,
        )
        .unwrap();
        model
            .stage_successor(
                "writer-a",
                &fixture.initial_snapshot.snapshot_id,
                fixture.initial_snapshot.generation,
                fixture.initial_authority_revision,
                fixture.initial_input_targets.clone(),
            )
            .unwrap();
        assert_eq!(model.activate_staged().unwrap().writer_id(), "writer-a");
        model
    }

    #[test]
    fn shared_fixture_invalidates_stales_retires_and_rearms() {
        let fixture = fixture();
        assert_eq!(fixture.schema, "org.ozma.interface-writer-handoff-test/1");
        assert_eq!(
            fixture.steps,
            [
                "activate-writer-a",
                "capture-confirmation-and-delta",
                "hold-pointer",
                "observe-generation-and-feedback-capability-change",
                "reject-stale-confirmation-and-delta",
                "stage-writer-b",
                "refuse-activation-before-retirement-ack",
                "acknowledge-writer-a-retirement",
                "activate-writer-b",
                "require-pointer-release-before-rearm"
            ]
        );

        let mut model = activate_initial(&fixture);
        let old_confirmation = model.confirmation_for("studio.select").unwrap();
        let old_delta = model.delta_for(1).unwrap();
        assert_eq!(
            model.input_down("pointer"),
            Ok(InputUpdate::AcceptedByModel)
        );

        let change = model
            .observe_snapshot(fixture.successor_snapshot.clone())
            .unwrap();
        assert_eq!(fixture.expected.snapshot_change, "invalidated");
        assert_eq!(change, SnapshotUpdate::Invalidated);
        assert_eq!(
            model.active_writer_id().map(str::to_owned),
            fixture.expected.active_writer_after_change
        );
        assert_eq!(
            model.retiring_writer_id(),
            Some(fixture.expected.retiring_writer_after_change.as_str())
        );
        assert_eq!(
            model.check_confirmation(&old_confirmation),
            Err(HandoffError::StaleConfirmation)
        );
        assert_eq!(fixture.expected.old_confirmation, "stale-confirmation");
        assert_eq!(
            model.accept_delta(&old_delta),
            Err(HandoffError::StaleDelta)
        );
        assert_eq!(fixture.expected.old_delta, "stale-delta");

        assert_eq!(
            model.stage_successor(
                "stale-writer",
                &fixture.initial_snapshot.snapshot_id,
                fixture.initial_snapshot.generation,
                fixture.initial_authority_revision,
                fixture.initial_input_targets.clone(),
            ),
            Err(HandoffError::StagedSnapshotChanged)
        );
        model
            .stage_successor(
                "writer-b",
                &fixture.successor_snapshot.snapshot_id,
                fixture.successor_snapshot.generation,
                fixture.successor_authority_revision,
                fixture.successor_input_targets.clone(),
            )
            .unwrap();
        assert_eq!(model.staged_writer_id(), Some("writer-b"));
        assert_eq!(
            model.activate_staged(),
            Err(HandoffError::RetirementPending)
        );
        assert_eq!(
            fixture.expected.activation_before_retirement_ack,
            "retirement-pending"
        );

        model.acknowledge_retirement("writer-a").unwrap();
        assert_eq!(model.activate_staged().unwrap().writer_id(), "writer-b");
        assert_eq!(
            model.active_writer_id(),
            Some(fixture.expected.active_writer_after_ack.as_str())
        );
        assert_eq!(
            model.input_down("pointer"),
            Err(HandoffError::ReleaseRequired)
        );
        assert_eq!(
            fixture.expected.held_pointer_before_release,
            "release-required"
        );
        assert_eq!(model.input_up("pointer"), Ok(InputUpdate::Released));
        assert_eq!(
            model.input_down("pointer"),
            Ok(InputUpdate::AcceptedByModel)
        );
        assert_eq!(fixture.expected.pointer_after_release, "accepted-by-model");

        let current_confirmation = model.confirmation_for("studio.seek").unwrap();
        assert_eq!(model.check_confirmation(&current_confirmation), Ok(()));
        let first_delta = model.delta_for(1).unwrap();
        assert_eq!(model.accept_delta(&first_delta), Ok(()));
        assert_eq!(
            model.accept_delta(&first_delta),
            Err(HandoffError::DuplicateOrOutOfOrderDelta)
        );
    }

    #[test]
    fn revocation_invalidates_immediately_and_new_grant_requires_new_stage() {
        let fixture = fixture();
        let mut model = activate_initial(&fixture);
        let old_confirmation = model.confirmation_for("studio.select").unwrap();
        assert_eq!(
            model.observe_authority(2, false),
            Ok(SnapshotUpdate::Invalidated)
        );
        assert_eq!(model.active_writer_id(), None);
        assert_eq!(model.retiring_writer_id(), Some("writer-a"));
        assert_eq!(
            model.check_confirmation(&old_confirmation),
            Err(HandoffError::NotAuthorized)
        );
        assert_eq!(
            model.stage_successor(
                "writer-b",
                &fixture.initial_snapshot.snapshot_id,
                fixture.initial_snapshot.generation,
                2,
                fixture.initial_input_targets.clone(),
            ),
            Err(HandoffError::NotAuthorized)
        );

        model.acknowledge_retirement("writer-a").unwrap();
        model.observe_authority(3, true).unwrap();
        model
            .stage_successor(
                "writer-b",
                &fixture.initial_snapshot.snapshot_id,
                fixture.initial_snapshot.generation,
                3,
                fixture.initial_input_targets.clone(),
            )
            .unwrap();
        model.activate_staged().unwrap();
        assert_eq!(
            model.check_confirmation(&old_confirmation),
            Err(HandoffError::StaleConfirmation)
        );
    }

    #[test]
    fn writer_retirement_is_required_even_without_snapshot_change() {
        let fixture = fixture();
        let mut model = activate_initial(&fixture);
        model
            .stage_successor(
                "writer-b",
                &fixture.initial_snapshot.snapshot_id,
                fixture.initial_snapshot.generation,
                fixture.initial_authority_revision,
                fixture.successor_input_targets.clone(),
            )
            .unwrap();
        assert_eq!(
            model.activate_staged(),
            Err(HandoffError::ActiveWriterStillEnabled)
        );
        model.retire_active().unwrap();
        assert_eq!(model.active_writer_id(), None);
        assert_eq!(model.retiring_writer_id(), Some("writer-a"));
        assert_eq!(
            model.activate_staged(),
            Err(HandoffError::RetirementPending)
        );
        model.acknowledge_retirement("writer-a").unwrap();
        assert_eq!(model.activate_staged().unwrap().writer_id(), "writer-b");
    }

    #[test]
    fn unsupported_lost_input_capability_cannot_be_staged() {
        let fixture = fixture();
        let mut model = SnapshotWriterHandoff::new(
            fixture.successor_snapshot.clone(),
            fixture.successor_authority_revision,
            true,
        )
        .unwrap();
        assert_eq!(
            model.stage_successor(
                "writer-c",
                &fixture.successor_snapshot.snapshot_id,
                fixture.successor_snapshot.generation,
                fixture.successor_authority_revision,
                BTreeMap::from([("touchscreen".into(), "studio.select".into())]),
            ),
            Err(HandoffError::UnsupportedInputCapability)
        );
    }
}
