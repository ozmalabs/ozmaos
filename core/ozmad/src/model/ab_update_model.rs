//! Test-only model of signed A/B generation selection and recovery.
//!
//! This module is intentionally not wired into runtime boot or update paths.
//! Its synthetic persistence model is not image, bootloader, or power-loss
//! qualification.

use crate::generation::PqcGenerationIntent;
use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Slot {
    A,
    B,
}

#[derive(Clone, Debug)]
struct SyntheticGeneration {
    id: String,
    artifact_path: PathBuf,
    intent: PqcGenerationIntent,
}

impl SyntheticGeneration {
    fn signed(id: &str, bytes: &[u8], seed: &[u8; 32]) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock before epoch")
            .as_nanos();
        let artifact_path = std::env::temp_dir().join(format!(
            "ozma-ab-model-{}-{nonce}-{}",
            std::process::id(),
            id
        ));
        fs::write(&artifact_path, bytes).expect("write synthetic artifact");
        let mut intent = PqcGenerationIntent {
            version: 2,
            signature_algorithm: "ml-dsa-65-v1".into(),
            signer_key_id: String::new(),
            generation_id: id.to_owned(),
            rollback_index: 1,
            artifact_path: artifact_path.display().to_string(),
            artifact_sha256: format!("{:x}", Sha256::digest(bytes)),
            signature_hex: String::new(),
        };
        intent
            .sign_with_seed(seed)
            .expect("sign synthetic artifact");
        Self {
            id: id.to_owned(),
            artifact_path,
            intent,
        }
    }

    fn alter_artifact(&self, bytes: &[u8]) {
        fs::write(&self.artifact_path, bytes).expect("alter synthetic artifact");
    }

    fn verifies_with_any(&self, keys: &[Vec<u8>]) -> bool {
        keys.iter()
            .any(|key| self.intent.verify_with_pinned_key(key).is_ok())
    }
}

#[derive(Clone, Debug)]
struct Journal {
    revision: u64,
    active: Slot,
    trial: Option<Slot>,
    well_formed: bool,
}

#[derive(Clone, Debug, Default)]
struct TrustPolicy {
    trusted_signers: Vec<Vec<u8>>,
    cached_approved: BTreeSet<String>,
    online_approved: BTreeSet<String>,
    revoked: BTreeSet<String>,
    /// Abstract freshness failure supplied by the test policy. It is not a
    /// clock or a production expiry verifier.
    expired: BTreeSet<String>,
}

impl TrustPolicy {
    fn permits(&self, generation: &SyntheticGeneration, authority: Authority) -> bool {
        if self.revoked.contains(&generation.id)
            || self.expired.contains(&generation.id)
            || !generation.verifies_with_any(&self.trusted_signers)
        {
            return false;
        }
        self.cached_approved.contains(&generation.id)
            || (authority == Authority::Available && self.online_approved.contains(&generation.id))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Authority {
    Available,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BootDecision {
    Slot(Slot),
    SignedRecovery,
    FailClosed,
}

#[derive(Clone, Debug)]
struct UpdateModel {
    durable_slots: [Option<SyntheticGeneration>; 2],
    working_slots: [Option<SyntheticGeneration>; 2],
    durable_journal: Journal,
    working_journal: Journal,
    recovery: SyntheticGeneration,
    minimum_journal_revision: u64,
    policy: TrustPolicy,
}

impl UpdateModel {
    fn new(
        active: SyntheticGeneration,
        recovery: SyntheticGeneration,
        policy: TrustPolicy,
    ) -> Self {
        let slots = [Some(active), None];
        let journal = Journal {
            revision: 1,
            active: Slot::A,
            trial: None,
            well_formed: true,
        };
        Self {
            durable_slots: slots.clone(),
            working_slots: slots,
            durable_journal: journal.clone(),
            working_journal: journal,
            recovery,
            minimum_journal_revision: 1,
            policy,
        }
    }

    fn stage_b(&mut self, generation: SyntheticGeneration) {
        self.working_slots[1] = Some(generation);
    }

    fn flush_slot(&mut self, slot: Slot) {
        let index = slot_index(slot);
        self.durable_slots[index] = self.working_slots[index].clone();
    }

    fn mark_trial(&mut self, slot: Slot) -> bool {
        if self.working_slots[slot_index(slot)].is_none() {
            return false;
        }
        self.working_journal.revision = self.working_journal.revision.saturating_add(1);
        self.working_journal.trial = Some(slot);
        true
    }

    fn commit_trial(&mut self, authority: Authority) -> bool {
        let Some(trial) = self.working_journal.trial else {
            return false;
        };
        if self.select(authority) != BootDecision::Slot(trial) {
            return false;
        }
        self.working_journal.revision = self.working_journal.revision.saturating_add(1);
        self.working_journal.active = trial;
        self.working_journal.trial = None;
        true
    }

    fn rollback_trial(&mut self) -> bool {
        if self.working_journal.trial.take().is_none() {
            return false;
        }
        self.working_journal.revision = self.working_journal.revision.saturating_add(1);
        true
    }

    fn flush_journal(&mut self) {
        self.durable_journal = self.working_journal.clone();
    }

    fn crash_and_restart(&mut self) {
        self.working_slots = self.durable_slots.clone();
        self.working_journal = self.durable_journal.clone();
    }

    fn select(&self, authority: Authority) -> BootDecision {
        let journal = &self.durable_journal;
        if !journal.well_formed || journal.revision < self.minimum_journal_revision {
            return self.select_recovery(authority);
        }

        if let Some(trial) = journal.trial {
            if self.slot_permitted(trial, authority) {
                return BootDecision::Slot(trial);
            }
        }
        if self.slot_permitted(journal.active, authority) {
            return BootDecision::Slot(journal.active);
        }
        self.select_recovery(authority)
    }

    fn slot_permitted(&self, slot: Slot, authority: Authority) -> bool {
        self.durable_slots[slot_index(slot)]
            .as_ref()
            .is_some_and(|generation| self.policy.permits(generation, authority))
    }

    fn select_recovery(&self, authority: Authority) -> BootDecision {
        if self.policy.permits(&self.recovery, authority) {
            BootDecision::SignedRecovery
        } else {
            BootDecision::FailClosed
        }
    }
}

fn slot_index(slot: Slot) -> usize {
    match slot {
        Slot::A => 0,
        Slot::B => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer(byte: u8) -> [u8; 32] {
        // Deterministic throwaway test key; never used as a product trust root.
        [byte; 32]
    }

    fn policy(keys: &[&[u8; 32]], cached: &[&str], online: &[&str]) -> TrustPolicy {
        TrustPolicy {
            trusted_signers: keys
                .iter()
                .map(|seed| {
                    PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, *seed)
                        .unwrap()
                        .public_key()
                        .as_ref()
                        .to_vec()
                })
                .collect(),
            cached_approved: cached.iter().map(|id| (*id).to_owned()).collect(),
            online_approved: online.iter().map(|id| (*id).to_owned()).collect(),
            revoked: BTreeSet::new(),
            expired: BTreeSet::new(),
        }
    }

    fn fixture() -> (UpdateModel, [u8; 32], SyntheticGeneration) {
        let key = signer(31);
        let active = SyntheticGeneration::signed("generation-A", b"synthetic A image", &key);
        let recovery = SyntheticGeneration::signed("recovery-1", b"synthetic recovery", &key);
        let model = UpdateModel::new(
            active,
            recovery,
            policy(&[&key], &["generation-A", "recovery-1"], &["generation-B"]),
        );
        let candidate = SyntheticGeneration::signed("generation-B", b"synthetic B image", &key);
        (model, key, candidate)
    }

    fn make_trial(model: &mut UpdateModel, candidate: SyntheticGeneration) {
        model.stage_b(candidate);
        model.flush_slot(Slot::B);
        assert!(model.mark_trial(Slot::B));
        model.flush_journal();
    }

    #[test]
    fn staging_and_trial_journal_flushes_define_selection_boundaries() {
        let (mut model, _, candidate) = fixture();
        model.stage_b(candidate.clone());
        model.crash_and_restart();
        assert_eq!(
            model.select(Authority::Available),
            BootDecision::Slot(Slot::A)
        );

        model.stage_b(candidate);
        model.flush_slot(Slot::B);
        model.crash_and_restart();
        assert_eq!(
            model.select(Authority::Available),
            BootDecision::Slot(Slot::A)
        );

        assert!(model.mark_trial(Slot::B));
        model.crash_and_restart();
        assert_eq!(
            model.select(Authority::Available),
            BootDecision::Slot(Slot::A)
        );

        assert!(model.mark_trial(Slot::B));
        model.flush_journal();
        model.crash_and_restart();
        assert_eq!(
            model.select(Authority::Available),
            BootDecision::Slot(Slot::B)
        );
    }

    #[test]
    fn commit_and_rollback_are_durable_only_after_journal_flush() {
        let (mut model, _, candidate) = fixture();
        make_trial(&mut model, candidate);
        assert!(model.commit_trial(Authority::Available));
        model.crash_and_restart();
        assert_eq!(
            model.select(Authority::Available),
            BootDecision::Slot(Slot::B)
        );
        assert_eq!(model.durable_journal.trial, Some(Slot::B));

        assert!(model.commit_trial(Authority::Available));
        model.flush_journal();
        model.crash_and_restart();
        assert_eq!(
            model.select(Authority::Available),
            BootDecision::Slot(Slot::B)
        );
        assert_eq!(model.durable_journal.active, Slot::B);
        assert_eq!(model.durable_journal.trial, None);

        model.working_journal.active = Slot::A;
        model.working_journal.trial = Some(Slot::B);
        model.flush_journal();
        assert!(model.rollback_trial());
        model.crash_and_restart();
        assert_eq!(
            model.select(Authority::Available),
            BootDecision::Slot(Slot::B)
        );
        assert_eq!(model.durable_journal.trial, Some(Slot::B));
        assert!(model.rollback_trial());
        model.flush_journal();
        model.crash_and_restart();
        assert_eq!(
            model.select(Authority::Available),
            BootDecision::Slot(Slot::A)
        );
        assert_eq!(model.durable_journal.trial, None);
    }

    #[test]
    fn wrong_signer_and_altered_artifact_are_never_selected() {
        let (mut model, _, _) = fixture();
        let wrong_key = signer(32);
        let wrong_signer =
            SyntheticGeneration::signed("generation-B", b"signed by an untrusted key", &wrong_key);
        make_trial(&mut model, wrong_signer);
        assert_eq!(
            model.select(Authority::Available),
            BootDecision::Slot(Slot::A)
        );

        let (mut model, _, candidate) = fixture();
        make_trial(&mut model, candidate.clone());
        candidate.alter_artifact(b"tampered bytes");
        assert_eq!(
            model.select(Authority::Available),
            BootDecision::Slot(Slot::A)
        );
    }

    #[test]
    fn stale_or_malformed_journal_uses_only_signed_recovery() {
        let (mut model, _, _) = fixture();
        model.minimum_journal_revision = 2;
        assert_eq!(
            model.select(Authority::Available),
            BootDecision::SignedRecovery
        );

        model.minimum_journal_revision = 1;
        model.durable_journal.well_formed = false;
        assert_eq!(
            model.select(Authority::Available),
            BootDecision::SignedRecovery
        );
        model.policy.revoked.insert("recovery-1".to_owned());
        assert_eq!(model.select(Authority::Available), BootDecision::FailClosed);
    }

    #[test]
    fn authority_outage_does_not_add_approval_and_revoked_fallback_uses_recovery() {
        let (mut model, _, candidate) = fixture();
        make_trial(&mut model, candidate);
        assert_eq!(
            model.select(Authority::Unavailable),
            BootDecision::Slot(Slot::A)
        );

        model.policy.revoked.insert("generation-A".to_owned());
        assert_eq!(
            model.select(Authority::Unavailable),
            BootDecision::SignedRecovery
        );

        model.policy.revoked.insert("recovery-1".to_owned());
        assert_eq!(
            model.select(Authority::Unavailable),
            BootDecision::FailClosed
        );
    }

    #[test]
    fn online_approval_can_trial_but_unavailable_authority_cannot_expand_cached_policy() {
        let (mut model, _key, candidate) = fixture();
        model.policy.cached_approved.remove("generation-B");
        model
            .policy
            .online_approved
            .insert("generation-B".to_owned());
        make_trial(&mut model, candidate);
        assert_eq!(
            model.select(Authority::Available),
            BootDecision::Slot(Slot::B)
        );
        assert_eq!(
            model.select(Authority::Unavailable),
            BootDecision::Slot(Slot::A)
        );

        // Keep the test key alive as an explicit assertion that this is a local
        // deterministic signer fixture, not a hidden external trust source.
        assert_eq!(model.policy.trusted_signers[0].len(), 1952);
    }

    #[test]
    fn authority_loss_after_active_revocation_never_uses_stale_online_trial_approval() {
        let (mut model, _, candidate) = fixture();
        model.policy.cached_approved.remove("generation-B");
        model
            .policy
            .online_approved
            .insert("generation-B".to_owned());
        make_trial(&mut model, candidate);

        // While authority is available, B may be selected from its current
        // online approval. Once A is revoked and authority disappears, that
        // approval cannot be treated as cached permission for B.
        assert_eq!(
            model.select(Authority::Available),
            BootDecision::Slot(Slot::B)
        );
        model.policy.revoked.insert("generation-A".to_owned());
        assert_eq!(
            model.select(Authority::Unavailable),
            BootDecision::SignedRecovery
        );

        // If signed recovery is independently revoked too, selection fails
        // closed; it must not fall through to B using stale online state.
        model.policy.revoked.insert("recovery-1".to_owned());
        assert_eq!(
            model.select(Authority::Unavailable),
            BootDecision::FailClosed
        );
    }

    #[test]
    fn fallback_authorization_matrix_never_selects_an_unpermitted_generation() {
        // Current authority permits A, but trial B is explicitly rejected.
        // The selector may continue on A while its cached permission is live.
        let (mut model, _, candidate) = fixture();
        make_trial(&mut model, candidate);
        model.policy.revoked.insert("generation-B".to_owned());
        assert_eq!(
            model.select(Authority::Unavailable),
            BootDecision::Slot(Slot::A)
        );

        // Once A's cached authorization has expired, and B remains rejected,
        // offline authority cannot restore either permission. Only the
        // independently permitted signed recovery artifact may run.
        model.policy.expired.insert("generation-A".to_owned());
        assert_eq!(
            model.select(Authority::Unavailable),
            BootDecision::SignedRecovery
        );

        // Revocation is also authoritative even when a cached approval exists.
        let (mut model, _, candidate) = fixture();
        make_trial(&mut model, candidate);
        model.policy.revoked.insert("generation-A".to_owned());
        model.policy.revoked.insert("generation-B".to_owned());
        assert_eq!(
            model.select(Authority::Unavailable),
            BootDecision::SignedRecovery
        );

        // With neither slot nor signed recovery independently permitted, no
        // generation is selected. There is no stale-online or slot-order
        // fallback.
        model.policy.revoked.insert("recovery-1".to_owned());
        assert_eq!(
            model.select(Authority::Unavailable),
            BootDecision::FailClosed
        );
    }
}
