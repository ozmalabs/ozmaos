//! A/B planning and ordered operations on externally authenticated Core generations.
use crate::platform_update_authority::{
    advance_rollback_floor, commit_boot_metadata, BootMetadataSnapshot as Snapshot,
    BootMetadataState as State, BootMetadataTransactions, GenerationReference as Generation,
    PlatformUpdateError as Error, ProtectedRollbackFloor, RollbackFloorState as Floor,
};

fn floor(g: &Generation) -> Floor {
    Floor {
        rollback_index: g.rollback_index,
        generation_id: g.generation_id.clone(),
        artifact_sha256: g.artifact_sha256.clone(),
    }
}

/// Plan one attempt only after signature checks and slot readback by the host.
pub fn trial(current: &State, protected: &Floor, candidate: Generation) -> Result<State, Error> {
    current.validate(protected)?;
    if current.trial.is_some()
        || floor(&current.active) != *protected
        || current.active.boot_entry_id == candidate.boot_entry_id
        || current.recovery.boot_entry_id == candidate.boot_entry_id
        || current.active.boot_entry_id == current.recovery.boot_entry_id
    {
        return Err(Error::InvalidMetadata);
    }
    if candidate.rollback_index <= protected.rollback_index {
        return Err(Error::RollbackDenied);
    }
    current
        .recovery
        .validate_against_floor(&floor(&candidate))?;
    let next = State {
        trial: Some(candidate),
        trial_one_shot: true,
        ..current.clone()
    };
    next.validate(protected)?;
    Ok(next)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Promote(State),
    Advance(Floor),
    Complete,
}

/// Re-evaluate a trusted appraisal decision against fresh platform readback.
/// This profile requires an exact +1 revision for the promotion transaction.
pub fn reconcile(
    appraised: &Snapshot,
    old: &Floor,
    observed: &Snapshot,
    protected: &Floor,
) -> Result<Action, Error> {
    let state = &appraised.state;
    if state.trial_one_shot {
        return Err(Error::InvalidMetadata);
    }
    let candidate = state.trial.clone().ok_or(Error::InvalidMetadata)?;
    trial(
        &State {
            trial: None,
            ..state.clone()
        },
        old,
        candidate.clone(),
    )?;
    let next = floor(&candidate);
    let promoted = State {
        active: candidate,
        trial: None,
        recovery: state.recovery.clone(),
        trial_one_shot: false,
    };
    promoted.validate(&next)?;
    let revision = appraised
        .revision
        .checked_add(1)
        .ok_or(Error::InvalidMetadata)?;
    if observed == appraised && protected == old {
        return Ok(Action::Promote(promoted));
    }
    if observed.state == promoted && observed.revision == revision {
        if protected == old {
            return Ok(Action::Advance(next));
        }
        if protected == &next {
            return Ok(Action::Complete);
        }
    }
    Err(Error::CommitOutcomeUnknown)
}

/// Only a terminal, independently authenticated platform readback can release
/// the application fence. Never treat the promoted selector alone as success.
pub fn catalog_outcome(
    appraised: &Snapshot,
    old: &Floor,
    observed: &Snapshot,
    protected: &Floor,
) -> Result<String, Error> {
    if matches!(
        reconcile(appraised, old, observed, protected),
        Ok(Action::Complete)
    ) {
        return Ok(observed.state.active.generation_id.clone());
    }
    // Validate the original consumed trial before accepting explicit fallback.
    if !matches!(
        reconcile(appraised, old, appraised, old),
        Ok(Action::Promote(_))
    ) || protected != old
        || appraised.revision.checked_add(1) != Some(observed.revision)
        || observed.state.trial.is_some()
        || observed.state.trial_one_shot
        || observed.state.active != appraised.state.active
        || observed.state.recovery != appraised.state.recovery
    {
        return Err(Error::CommitOutcomeUnknown);
    }
    observed.state.validate(protected)?;
    Ok(observed.state.active.generation_id.clone())
}

/// A trusted platform appraisal, bound by the caller to the consumed trial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Appraisal {
    Accept,
    Reject,
}

/// Re-read after every transition. A retry must use the same independently
/// persisted appraisal and old floor. Never retry an uncertain write inline.
pub fn finish_trial(
    metadata: &mut impl BootMetadataTransactions,
    protected: &mut impl ProtectedRollbackFloor,
    appraised: &Snapshot,
    old: &Floor,
    decision: Appraisal,
) -> Result<(Snapshot, Floor), Error> {
    for _ in 0..3 {
        let observed = metadata.inspect()?;
        let current = protected.read_floor()?;
        if catalog_outcome(appraised, old, &observed, &current).is_ok() {
            let expected = match decision {
                Appraisal::Accept => appraised
                    .state
                    .trial
                    .as_ref()
                    .ok_or(Error::InvalidMetadata)?,
                Appraisal::Reject => &appraised.state.active,
            };
            if &observed.state.active != expected
                || metadata.inspect()? != observed
                || protected.read_floor()? != current
            {
                return Err(Error::CommitOutcomeUnknown);
            }
            return Ok((observed, current));
        }
        match reconcile(appraised, old, &observed, &current)? {
            Action::Promote(mut next) => {
                if decision == Appraisal::Reject {
                    next.active = appraised.state.active.clone();
                }
                commit_boot_metadata(protected, metadata, &observed, &next)?;
            }
            Action::Advance(next) if decision == Appraisal::Accept => {
                advance_rollback_floor(protected, &observed, old, &next)?;
            }
            _ => return Err(Error::CommitOutcomeUnknown),
        }
    }
    Err(Error::CommitOutcomeUnknown)
}

/// Serve a single catalog challenge using a provider-owned plan binding and
/// signing key. Read-only: clients cannot trigger a promotion by requesting
/// evidence. The caller supplies the authenticated consumed trial and old floor
/// stored by the platform under this exact plan, never client-supplied JSON.
pub fn signed_catalog_readback(
    metadata: &mut impl BootMetadataTransactions,
    protected: &mut impl ProtectedRollbackFloor,
    plan: &[u8; 32],
    appraised: &Snapshot,
    old: &Floor,
    request: &[u8],
    key: &ed25519_dalek::SigningKey,
) -> Result<Vec<u8>, Error> {
    use ed25519_dalek::Signer;
    let packet = request
        .strip_prefix(b"ozma-core-readback-v1\0")
        .ok_or(Error::InvalidTransaction)?;
    if packet.len() != 64 || &packet[..32] != plan {
        return Err(Error::InvalidTransaction);
    }
    let observed = metadata.inspect()?;
    let current = protected.read_floor()?;
    catalog_outcome(appraised, old, &observed, &current)?;
    if metadata.inspect()? != observed || protected.read_floor()? != current {
        return Err(Error::CommitOutcomeUnknown);
    }
    let body=serde_json::to_vec(&serde_json::json!({"appraised":appraised,"old":old,"observed":observed,"protected":current}))
        .map_err(|_|Error::InvalidMetadata)?;
    if body.len() > 65536 {
        return Err(Error::InvalidMetadata);
    }
    let signature = key.sign(&[request, body.as_slice()].concat());
    Ok([signature.to_bytes().as_slice(), body.as_slice()].concat())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn entry(id: &str, i: u64) -> Generation {
        Generation {
            generation_id: id.into(),
            boot_entry_id: id.into(),
            artifact_sha256: format!("{i:064x}"),
            rollback_index: i,
        }
    }
    #[test]
    fn restart_at_every_promotion_boundary() {
        let mut current = State {
            active: entry("a", 1),
            trial: None,
            recovery: entry("rescue", 10),
            trial_one_shot: false,
        };
        for i in 2..=5 {
            let old = floor(&current.active);
            let candidate = entry(if i % 2 == 0 { "b" } else { "a" }, i);
            let mut prior = Snapshot {
                revision: 3 * i,
                state: trial(&current, &old, candidate.clone()).unwrap(),
            };
            assert!(reconcile(&prior, &old, &prior, &old).is_err());
            prior.state.trial_one_shot = false;
            let Action::Promote(state) = reconcile(&prior, &old, &prior, &old).unwrap() else {
                panic!()
            };
            let mut after = Snapshot {
                revision: prior.revision + 1,
                state,
            };
            let new = floor(&candidate);
            assert!(catalog_outcome(&prior, &old, &after, &old).is_err());
            assert_eq!(
                catalog_outcome(&prior, &old, &after, &new).unwrap(),
                candidate.generation_id
            );
            let mut fallback = after.clone();
            fallback.state.active = prior.state.active.clone();
            assert_eq!(
                catalog_outcome(&prior, &old, &fallback, &old).unwrap(),
                old.generation_id
            );
            assert!(catalog_outcome(&prior, &old, &fallback, &new).is_err());
            assert_eq!(
                reconcile(&prior, &old, &after, &old),
                Ok(Action::Advance(new.clone()))
            );
            assert_eq!(reconcile(&prior, &old, &after, &new), Ok(Action::Complete));
            assert!(reconcile(&prior, &old, &prior, &new).is_err());
            after.revision += 1;
            assert_eq!(
                reconcile(&prior, &old, &after, &new),
                Err(Error::CommitOutcomeUnknown)
            );
            current = after.state;
        }
        let f = floor(&current.active);
        for invalid in [
            entry("b", 5),
            entry("b", 10),
            entry("b", 11),
            entry("a", 6),
            entry("rescue", 6),
        ] {
            assert!(trial(&current, &f, invalid).is_err());
        }
    }
}
