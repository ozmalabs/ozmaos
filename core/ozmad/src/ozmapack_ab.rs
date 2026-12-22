//! Pure A/B planning for externally authenticated Core generations. No boot I/O.
use crate::platform_update_authority::{
    BootMetadataSnapshot as Snapshot, BootMetadataState as State,
    GenerationReference as Generation, PlatformUpdateError as Error, RollbackFloorState as Floor,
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
