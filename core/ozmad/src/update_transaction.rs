//! Development-only durable metadata transaction for signed Core generations.
//!
//! The journal verifies staged artifact digests and ML-DSA-65 signatures
//! against caller-pinned keys, then records trial, commit, or rollback metadata using an
//! atomic file replacement. It does not write boot slots, select at boot,
//! enforce anti-rollback, measure an image, or qualify power-loss behavior.
//! If rename succeeds but parent-directory sync fails, the caller receives an
//! explicit uncertain-commit result and must reopen/inspect before retrying.

use crate::generation::{
    GenerationEnvelope, GenerationTrustKey, IntentError, MAX_DESCRIPTOR_BYTES,
};
use crate::generation_trust_policy::CoreGenerationTrustPolicy;
use aws_lc_rs::signature::{
    KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
};
#[cfg(test)]
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const JOURNAL_FORMAT: u32 = 1;
const MAX_JOURNAL_BYTES: u64 = 3 * MAX_DESCRIPTOR_BYTES as u64 + 16 * 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PersistBoundary {
    TempWrite,
    TempSync,
    Rename,
    ParentSync,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    format: u32,
    revision: u64,
    active: GenerationEnvelope,
    trial: Option<GenerationEnvelope>,
    recovery: GenerationEnvelope,
    #[serde(default)]
    last_trial_outcome: Option<TrialOutcomeAttestation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrialOutcomeDecision {
    HealthApproved,
    HealthRejected,
}

/// A signed report from a caller-authorized boot health policy. This proves
/// only that the pinned signing key attested to a decision for this exact
/// trial/revision/attempt; it does not establish trustworthy measurements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrialOutcomeAttestation {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key_id: Option<String>,
    pub based_on_revision: u64,
    pub generation_id: String,
    pub artifact_sha256: String,
    pub boot_attempt_id: String,
    pub decision: TrialOutcomeDecision,
    pub signature_hex: String,
}

const ML_DSA_65_TRIAL_OUTCOME_PROFILE_ID: &str = "core-trial-outcome-v2";
const ML_DSA_65_TRIAL_OUTCOME_PUBLIC_KEY_BYTES: usize = 1952;
const ML_DSA_65_TRIAL_OUTCOME_SIGNATURE_BYTES: usize = 3309;

impl TrialOutcomeAttestation {
    pub fn signing_message(&self) -> Result<Vec<u8>, UpdateError> {
        if self.based_on_revision == 0
            || !valid_token(&self.generation_id)
            || !valid_token(&self.boot_attempt_id)
            || self.artifact_sha256.len() != 64
            || !self.artifact_sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(UpdateError::InvalidTrialOutcome);
        }
        let mut out = match self.version {
            1 if self.signature_algorithm.is_none() && self.signer_key_id.is_none() => {
                b"OZMAOS-TRIAL-OUTCOME\0v1\0".to_vec()
            }
            2 if self.signature_algorithm.as_deref() == Some("ml-dsa-65-v1")
                && self.signer_key_id.as_deref().is_some_and(valid_token) =>
            {
                let key_id = self.signer_key_id.as_deref().unwrap_or_default();
                let mut message = b"OZMAOS-TRIAL-OUTCOME\0v2\0".to_vec();
                message.push(2); // Shared Ozma ML-DSA-65 suite byte.
                append_field(&mut message, key_id.as_bytes())?;
                append_field(&mut message, ML_DSA_65_TRIAL_OUTCOME_PROFILE_ID.as_bytes())?;
                message
            }
            _ => return Err(UpdateError::InvalidTrialOutcome),
        };
        out.extend_from_slice(&self.based_on_revision.to_be_bytes());
        append_field(&mut out, self.generation_id.as_bytes())?;
        append_field(
            &mut out,
            self.artifact_sha256.to_ascii_lowercase().as_bytes(),
        )?;
        append_field(&mut out, self.boot_attempt_id.as_bytes())?;
        out.push(match self.decision {
            TrialOutcomeDecision::HealthApproved => 1,
            TrialOutcomeDecision::HealthRejected => 2,
        });
        Ok(out)
    }

    /// Test/development authority helper. Production keys must remain outside
    /// the guest and policy must independently authenticate health evidence.
    #[cfg(test)]
    pub fn sign_with_key(&mut self, key: &SigningKey) -> Result<(), UpdateError> {
        if self.version != 1 || self.signature_algorithm.is_some() || self.signer_key_id.is_some() {
            return Err(UpdateError::InvalidTrialOutcome);
        }
        self.signature_hex = hex(&key.sign(&self.signing_message()?).to_bytes());
        Ok(())
    }

    /// Test/development helper for the ML-DSA-65 v2 outcome profile.
    pub fn sign_with_ml_dsa_seed(&mut self, seed: &[u8; 32]) -> Result<Vec<u8>, UpdateError> {
        let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)
            .map_err(|_| UpdateError::InvalidTrialOutcome)?;
        let public_key = key.public_key().as_ref().to_vec();
        self.version = 2;
        self.signature_algorithm = Some("ml-dsa-65-v1".into());
        self.signer_key_id = Some(Self::ml_dsa_key_id(&public_key));
        let message = self.signing_message()?;
        let mut signature = vec![0; ML_DSA_65_TRIAL_OUTCOME_SIGNATURE_BYTES];
        key.sign(&message, &mut signature)
            .map_err(|_| UpdateError::InvalidTrialOutcome)?;
        self.signature_hex = hex(&signature);
        Ok(public_key)
    }

    pub fn ml_dsa_key_id(public_key: &[u8]) -> String {
        format!("core-trial-outcome-{:x}", sha2::Sha256::digest(public_key))
    }

    pub fn verify_with_ml_dsa_key(&self, public_key: &[u8]) -> Result<(), UpdateError> {
        let expected_key_id = Self::ml_dsa_key_id(public_key);
        if self.version != 2
            || self.signature_algorithm.as_deref() != Some("ml-dsa-65-v1")
            || public_key.len() != ML_DSA_65_TRIAL_OUTCOME_PUBLIC_KEY_BYTES
            || self.signature_hex.len() != ML_DSA_65_TRIAL_OUTCOME_SIGNATURE_BYTES * 2
            || !self
                .signature_hex
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || self.signer_key_id.as_deref() != Some(expected_key_id.as_str())
        {
            return Err(UpdateError::InvalidTrialOutcome);
        }
        let message = self.signing_message()?;
        let signature = decode_hex_bytes(&self.signature_hex)?;
        UnparsedPublicKey::new(&ML_DSA_65, public_key)
            .verify(&message, &signature)
            .map_err(|_| UpdateError::InvalidTrialOutcome)
    }

    fn verify_with_trust(&self, trust: &TrialOutcomeTrustKey) -> Result<(), UpdateError> {
        match (self.version, trust) {
            (2, TrialOutcomeTrustKey::MlDsa65(key)) => self.verify_with_ml_dsa_key(key),
            _ => Err(UpdateError::InvalidTrialOutcome),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootCandidate {
    Trial { generation_id: String },
    Active { generation_id: String },
    Recovery { generation_id: String },
}

#[derive(Debug)]
pub enum UpdateError {
    Io(io::Error),
    InvalidJournal,
    JournalTooLarge,
    UnsafeJournal,
    RevisionExhausted,
    TrialAlreadyPending,
    NoTrialPending,
    DuplicateGeneration,
    InvalidIntent(IntentError),
    InvalidTrialOutcome,
    WriterLocked,
    /// The journal rename completed, but syncing its parent failed. Reopen and
    /// inspect the revision before retrying; the replacement may be visible.
    CommitOutcomeUnknown,
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "update journal I/O failed: {error}"),
            Self::InvalidJournal => write!(f, "update journal is invalid"),
            Self::JournalTooLarge => write!(f, "update journal exceeds size limit"),
            Self::UnsafeJournal => write!(f, "update journal ownership or mode is unsafe"),
            Self::RevisionExhausted => write!(f, "update journal revision exhausted"),
            Self::TrialAlreadyPending => write!(f, "a trial generation is already pending"),
            Self::NoTrialPending => write!(f, "no trial generation is pending"),
            Self::DuplicateGeneration => write!(f, "generation ID is already active or recovery"),
            Self::InvalidIntent(error) => write!(f, "generation intent rejected: {error}"),
            Self::InvalidTrialOutcome => write!(f, "trial outcome attestation is invalid"),
            Self::WriterLocked => write!(f, "update journal already has a writer"),
            Self::CommitOutcomeUnknown => write!(
                f,
                "update journal commit outcome is unknown; inspect the revision before retrying"
            ),
        }
    }
}

impl std::error::Error for UpdateError {}
impl From<io::Error> for UpdateError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Single-writer journal. A caller must hold an external exclusive lock if
/// multiple processes could open the same journal. The active and recovery
/// descriptors remain in the record while a trial is pending.
pub struct UpdateTransaction {
    path: PathBuf,
    owner_uid: u32,
    trust: UpdateTrust,
    journal: Journal,
    /// A post-rename sync error leaves the durable head uncertain. Require
    /// callers to drop and reopen so retries start from the observed journal.
    commit_uncertain: bool,
    _writer_lock: File,
}

/// Algorithm-tagged trust for the separate ML-DSA trial-outcome authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrialOutcomeTrustKey {
    MlDsa65(Vec<u8>),
}

/// ML-DSA artifact signer and separate ML-DSA trial-outcome authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateTrust {
    pub generation_signer: GenerationTrustKey,
    pub trial_outcome_signer: TrialOutcomeTrustKey,
}

impl UpdateTrust {
    pub fn with_outcome_signer(
        generation_signer: GenerationTrustKey,
        trial_outcome_signer: TrialOutcomeTrustKey,
    ) -> Self {
        Self {
            generation_signer,
            trial_outcome_signer,
        }
    }

    /// Bind the root-owned Core-generation signer to the journal while
    /// requiring the caller to provide the independently configured
    /// trial-outcome authority. The two signed domains must remain separate.
    pub fn from_core_generation_policy(
        generation_policy: &CoreGenerationTrustPolicy,
        trial_outcome_signer: TrialOutcomeTrustKey,
    ) -> Self {
        Self::with_outcome_signer(generation_policy.trust_key().clone(), trial_outcome_signer)
    }
}

impl UpdateTransaction {
    /// Initialize a journal using the configured root-owned generation
    /// policy. The trial-outcome signer is supplied separately because this
    /// policy authorizes generation descriptors only.
    pub fn initialize_with_root_generation_policy(
        path: impl Into<PathBuf>,
        owner_uid: u32,
        policy_path: &Path,
        trial_outcome_signer: TrialOutcomeTrustKey,
        active: impl Into<GenerationEnvelope>,
        recovery: impl Into<GenerationEnvelope>,
    ) -> Result<Self, UpdateError> {
        let policy = CoreGenerationTrustPolicy::load(policy_path, owner_uid)?;
        let trust = UpdateTrust::from_core_generation_policy(&policy, trial_outcome_signer);
        Self::initialize_with_trust(path, owner_uid, trust, active, recovery)
    }

    pub fn initialize_with_trust(
        path: impl Into<PathBuf>,
        owner_uid: u32,
        trust: UpdateTrust,
        active: impl Into<GenerationEnvelope>,
        recovery: impl Into<GenerationEnvelope>,
    ) -> Result<Self, UpdateError> {
        let path = path.into();
        let active = active.into();
        let recovery = recovery.into();
        let writer_lock = acquire_writer_lock(&path, owner_uid)?;
        if fs::symlink_metadata(&path).is_ok() {
            return Err(UpdateError::UnsafeJournal);
        }
        reclaim_orphan_temp_files(&path, owner_uid)?;
        verify(&active, &trust.generation_signer)?;
        verify(&recovery, &trust.generation_signer)?;
        if active.generation_id == recovery.generation_id {
            return Err(UpdateError::DuplicateGeneration);
        }
        let transaction = Self {
            path,
            owner_uid,
            trust,
            journal: Journal {
                format: JOURNAL_FORMAT,
                revision: 1,
                active,
                trial: None,
                recovery,
                last_trial_outcome: None,
            },
            commit_uncertain: false,
            _writer_lock: writer_lock,
        };
        transaction.persist()?;
        Ok(transaction)
    }

    pub fn open_with_trust(
        path: impl Into<PathBuf>,
        owner_uid: u32,
        trust: UpdateTrust,
    ) -> Result<Self, UpdateError> {
        let path = path.into();
        let writer_lock = acquire_writer_lock(&path, owner_uid)?;
        let file = open_private_journal(&path, owner_uid)?;
        let metadata = file.metadata()?;
        if metadata.len() > MAX_JOURNAL_BYTES {
            return Err(UpdateError::JournalTooLarge);
        }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.take(MAX_JOURNAL_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(UpdateError::JournalTooLarge);
        }
        let journal: Journal =
            serde_json::from_slice(&bytes).map_err(|_| UpdateError::InvalidJournal)?;
        if journal.format != JOURNAL_FORMAT || journal.revision == 0 {
            return Err(UpdateError::InvalidJournal);
        }
        verify(&journal.active, &trust.generation_signer)?;
        verify(&journal.recovery, &trust.generation_signer)?;
        if let Some(trial) = &journal.trial {
            verify(trial, &trust.generation_signer)?;
        }
        if let Some(outcome) = &journal.last_trial_outcome {
            outcome.verify_with_trust(&trust.trial_outcome_signer)?;
            if outcome.based_on_revision >= journal.revision {
                return Err(UpdateError::InvalidJournal);
            }
            // When this is the most recent journal mutation, enforce the
            // transition that apply_trial_outcome can actually publish.
            // Older outcomes are retained across later begin/commit/rollback
            // mutations, so their resulting state can no longer be inferred.
            if outcome.based_on_revision.checked_add(1) == Some(journal.revision) {
                let consistent = match outcome.decision {
                    TrialOutcomeDecision::HealthApproved => {
                        journal.trial.is_none()
                            && journal.active.generation_id == outcome.generation_id
                            && journal
                                .active
                                .artifact_sha256
                                .eq_ignore_ascii_case(&outcome.artifact_sha256)
                    }
                    TrialOutcomeDecision::HealthRejected => {
                        journal.trial.is_none()
                            && journal.active.generation_id != outcome.generation_id
                            && journal.recovery.generation_id != outcome.generation_id
                    }
                };
                if !consistent {
                    return Err(UpdateError::InvalidJournal);
                }
            }
        }
        if journal.active.generation_id == journal.recovery.generation_id
            || journal.trial.as_ref().is_some_and(|trial| {
                trial.generation_id == journal.active.generation_id
                    || trial.generation_id == journal.recovery.generation_id
            })
        {
            return Err(UpdateError::InvalidJournal);
        }
        reclaim_orphan_temp_files(&path, owner_uid)?;
        Ok(Self {
            path,
            owner_uid,
            trust,
            journal,
            commit_uncertain: false,
            _writer_lock: writer_lock,
        })
    }

    /// Reopen an update journal under the current root-owned generation
    /// policy and the separately supplied trial-outcome trust. A policy/key
    /// change that cannot validate every journaled descriptor fails closed.
    pub fn open_with_root_generation_policy(
        path: impl Into<PathBuf>,
        owner_uid: u32,
        policy_path: &Path,
        trial_outcome_signer: TrialOutcomeTrustKey,
    ) -> Result<Self, UpdateError> {
        let policy = CoreGenerationTrustPolicy::load(policy_path, owner_uid)?;
        let trust = UpdateTrust::from_core_generation_policy(&policy, trial_outcome_signer);
        Self::open_with_trust(path, owner_uid, trust)
    }

    pub fn revision(&self) -> u64 {
        self.journal.revision
    }
    pub fn active_generation(&self) -> &str {
        &self.journal.active.generation_id
    }
    /// Return the signed active descriptor currently retained by the journal.
    /// Consumers must independently verify the booted artifact at their trust
    /// boundary; this accessor exposes metadata only.
    pub fn active_intent(&self) -> &GenerationEnvelope {
        &self.journal.active
    }
    pub fn trial_generation(&self) -> Option<&str> {
        self.journal
            .trial
            .as_ref()
            .map(|g| g.generation_id.as_str())
    }

    pub fn last_trial_outcome(&self) -> Option<&TrialOutcomeAttestation> {
        self.journal.last_trial_outcome.as_ref()
    }

    /// Apply a signed development health decision to the exact pending trial.
    /// The attestation is durably retained with the resulting active/trial
    /// state. The caller remains responsible for authenticating health policy.
    pub fn apply_trial_outcome(
        &mut self,
        outcome: TrialOutcomeAttestation,
    ) -> Result<u64, UpdateError> {
        self.apply_trial_outcome_with(outcome, |transaction| transaction.persist())
    }

    fn apply_trial_outcome_with(
        &mut self,
        outcome: TrialOutcomeAttestation,
        persist: impl FnOnce(&Self) -> Result<(), UpdateError>,
    ) -> Result<u64, UpdateError> {
        let candidate = self
            .journal
            .trial
            .clone()
            .ok_or(UpdateError::NoTrialPending)?;
        verify(&candidate, &self.trust.generation_signer)?;
        outcome.verify_with_trust(&self.trust.trial_outcome_signer)?;
        if outcome.based_on_revision != self.journal.revision
            || outcome.generation_id != candidate.generation_id
            || !outcome
                .artifact_sha256
                .eq_ignore_ascii_case(&candidate.artifact_sha256)
        {
            return Err(UpdateError::InvalidTrialOutcome);
        }
        self.mutate_with(
            |journal| {
                if outcome.decision == TrialOutcomeDecision::HealthApproved {
                    journal.active = candidate;
                }
                journal.trial = None;
                journal.last_trial_outcome = Some(outcome);
            },
            persist,
        )
    }

    /// Record a signed, already-staged candidate for a trial boot.
    pub fn begin_trial(
        &mut self,
        candidate: impl Into<GenerationEnvelope>,
    ) -> Result<u64, UpdateError> {
        self.begin_trial_with(candidate.into(), |transaction| transaction.persist())
    }

    fn begin_trial_with(
        &mut self,
        candidate: GenerationEnvelope,
        persist: impl FnOnce(&Self) -> Result<(), UpdateError>,
    ) -> Result<u64, UpdateError> {
        if self.journal.trial.is_some() {
            return Err(UpdateError::TrialAlreadyPending);
        }
        verify(&candidate, &self.trust.generation_signer)?;
        if candidate.generation_id == self.journal.active.generation_id
            || candidate.generation_id == self.journal.recovery.generation_id
        {
            return Err(UpdateError::DuplicateGeneration);
        }
        self.mutate_with(|journal| journal.trial = Some(candidate), persist)
    }

    /// Commit only after the caller's independent health policy approves the
    /// running trial. This method itself does not assess system health.
    pub fn commit_trial(&mut self, health_approved: bool) -> Result<u64, UpdateError> {
        self.commit_trial_with(health_approved, |transaction| transaction.persist())
    }

    fn commit_trial_with(
        &mut self,
        health_approved: bool,
        persist: impl FnOnce(&Self) -> Result<(), UpdateError>,
    ) -> Result<u64, UpdateError> {
        if !health_approved {
            return Err(UpdateError::InvalidJournal);
        }
        let candidate = self
            .journal
            .trial
            .clone()
            .ok_or(UpdateError::NoTrialPending)?;
        verify(&candidate, &self.trust.generation_signer)?;
        self.mutate_with(
            |journal| {
                journal.active = candidate;
                journal.trial = None;
            },
            persist,
        )
    }

    /// Clear a trial while preserving the active and recovery generations.
    /// Caller must independently establish that fallback is authorized.
    pub fn rollback_trial(&mut self, fallback_authorized: bool) -> Result<u64, UpdateError> {
        self.rollback_trial_with(fallback_authorized, |transaction| transaction.persist())
    }

    fn rollback_trial_with(
        &mut self,
        fallback_authorized: bool,
        persist: impl FnOnce(&Self) -> Result<(), UpdateError>,
    ) -> Result<u64, UpdateError> {
        if !fallback_authorized {
            return Err(UpdateError::InvalidJournal);
        }
        if self.journal.trial.is_none() {
            return Err(UpdateError::NoTrialPending);
        }
        self.mutate_with(|journal| journal.trial = None, persist)
    }

    /// Metadata-only candidate ordering. Real boot selection must be owned by
    /// a trusted boot verifier and must re-check the exact slot artifacts.
    pub fn development_candidate_order(&self) -> Vec<BootCandidate> {
        let mut candidates = Vec::with_capacity(3);
        if let Some(trial) = &self.journal.trial {
            candidates.push(BootCandidate::Trial {
                generation_id: trial.generation_id.clone(),
            });
        }
        candidates.push(BootCandidate::Active {
            generation_id: self.journal.active.generation_id.clone(),
        });
        candidates.push(BootCandidate::Recovery {
            generation_id: self.journal.recovery.generation_id.clone(),
        });
        candidates
    }

    /// Return the current candidate descriptors after rechecking their signed
    /// artifacts. This is for development selectors and diagnostics only; a
    /// boot verifier must independently authenticate the artifact at boot.
    pub fn development_candidate_descriptors(
        &self,
    ) -> Result<Vec<(BootCandidate, GenerationEnvelope)>, UpdateError> {
        let mut candidates = Vec::with_capacity(3);
        if let Some(trial) = &self.journal.trial {
            verify(trial, &self.trust.generation_signer)?;
            candidates.push((
                BootCandidate::Trial {
                    generation_id: trial.generation_id.clone(),
                },
                trial.clone(),
            ));
        }
        verify(&self.journal.active, &self.trust.generation_signer)?;
        candidates.push((
            BootCandidate::Active {
                generation_id: self.journal.active.generation_id.clone(),
            },
            self.journal.active.clone(),
        ));
        verify(&self.journal.recovery, &self.trust.generation_signer)?;
        candidates.push((
            BootCandidate::Recovery {
                generation_id: self.journal.recovery.generation_id.clone(),
            },
            self.journal.recovery.clone(),
        ));
        Ok(candidates)
    }

    fn mutate_with(
        &mut self,
        change: impl FnOnce(&mut Journal),
        persist: impl FnOnce(&Self) -> Result<(), UpdateError>,
    ) -> Result<u64, UpdateError> {
        if self.commit_uncertain {
            return Err(UpdateError::CommitOutcomeUnknown);
        }
        let revision = self
            .journal
            .revision
            .checked_add(1)
            .ok_or(UpdateError::RevisionExhausted)?;
        let previous = self.journal.clone();
        self.journal.revision = revision;
        change(&mut self.journal);
        if let Err(error) = persist(self) {
            if matches!(error, UpdateError::CommitOutcomeUnknown) {
                self.commit_uncertain = true;
            } else {
                self.journal = previous;
            }
            return Err(error);
        }
        Ok(revision)
    }

    fn persist(&self) -> Result<(), UpdateError> {
        self.persist_with(|parent| File::open(parent)?.sync_all())
    }

    fn persist_with(
        &self,
        sync_parent: impl FnOnce(&Path) -> io::Result<()>,
    ) -> Result<(), UpdateError> {
        self.persist_with_boundary_hook(|_| Ok(()), sync_parent)
    }

    fn persist_with_boundary_hook(
        &self,
        boundary_hook: impl FnMut(PersistBoundary) -> io::Result<()>,
        sync_parent: impl FnOnce(&Path) -> io::Result<()>,
    ) -> Result<(), UpdateError> {
        self.persist_with_hooks(boundary_hook, |_| {}, sync_parent)
    }

    #[cfg(test)]
    fn persist_with_crash_hook(
        &self,
        crash_hook: impl FnMut(PersistBoundary),
    ) -> Result<(), UpdateError> {
        self.persist_with_hooks(
            |_| Ok(()),
            crash_hook,
            |parent| File::open(parent)?.sync_all(),
        )
    }

    fn persist_with_hooks(
        &self,
        mut boundary_hook: impl FnMut(PersistBoundary) -> io::Result<()>,
        mut crash_hook: impl FnMut(PersistBoundary),
        sync_parent: impl FnOnce(&Path) -> io::Result<()>,
    ) -> Result<(), UpdateError> {
        let bytes = serde_json::to_vec(&self.journal).map_err(|_| UpdateError::InvalidJournal)?;
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(UpdateError::JournalTooLarge);
        }
        let parent = self.path.parent().ok_or(UpdateError::InvalidJournal)?;
        fs::create_dir_all(parent)?;
        let parent_metadata = fs::metadata(parent)?;
        if !parent_metadata.is_dir()
            || parent_metadata.uid() != self.owner_uid
            || parent_metadata.mode() & 0o077 != 0
        {
            return Err(UpdateError::UnsafeJournal);
        }
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temp = parent.join(format!(
            "{}{}-{sequence}.tmp",
            update_temp_prefix(&self.path),
            std::process::id()
        ));
        let mut options = OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        let mut renamed = false;
        let result = (|| -> Result<(), UpdateError> {
            let mut file = options.open(&temp)?;
            boundary_hook(PersistBoundary::TempWrite)?;
            file.write_all(&bytes)?;
            crash_hook(PersistBoundary::TempWrite);
            boundary_hook(PersistBoundary::TempSync)?;
            file.sync_all()?;
            crash_hook(PersistBoundary::TempSync);
            boundary_hook(PersistBoundary::Rename)?;
            fs::rename(&temp, &self.path)?;
            renamed = true;
            crash_hook(PersistBoundary::Rename);
            boundary_hook(PersistBoundary::ParentSync)?;
            sync_parent(parent)?;
            crash_hook(PersistBoundary::ParentSync);
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        match result {
            Err(UpdateError::Io(_)) if renamed => Err(UpdateError::CommitOutcomeUnknown),
            other => other,
        }
    }
}

fn update_temp_prefix(path: &Path) -> String {
    let path_digest = Sha256::digest(path.as_os_str().as_bytes());
    format!(".ozma-update-{}-", hex(&path_digest[..16]))
}

/// Remove only abandoned temporary publications for this exact journal. The
/// journal's writer lock is held by both initialize/open callers, and the
/// private parent prevents untrusted replacement while entries are checked.
fn reclaim_orphan_temp_files(path: &Path, owner_uid: u32) -> Result<(), UpdateError> {
    let parent = path.parent().ok_or(UpdateError::UnsafeJournal)?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    if !parent_metadata.is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.uid() != owner_uid
        || parent_metadata.mode() & 0o077 != 0
    {
        return Err(UpdateError::UnsafeJournal);
    }
    let prefix = update_temp_prefix(path);
    let mut removed = false;
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.starts_with(&prefix) || !name.ends_with(".tmp") {
            continue;
        }
        let candidate = entry.path();
        let metadata = fs::symlink_metadata(&candidate)?;
        if !metadata.file_type().is_file()
            || metadata.uid() != owner_uid
            || metadata.mode() & 0o077 != 0
            || metadata.nlink() != 1
        {
            return Err(UpdateError::UnsafeJournal);
        }
        fs::remove_file(candidate)?;
        removed = true;
    }
    if removed {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn verify(intent: &GenerationEnvelope, key: &GenerationTrustKey) -> Result<(), UpdateError> {
    key.verify(intent)
        .map(|_| ())
        .map_err(UpdateError::InvalidIntent)
}

fn valid_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn append_field(out: &mut Vec<u8>, field: &[u8]) -> Result<(), UpdateError> {
    let len = u32::try_from(field.len()).map_err(|_| UpdateError::InvalidTrialOutcome)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_bytes(value: &str) -> Result<Vec<u8>, UpdateError> {
    if !value.len().is_multiple_of(2) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(UpdateError::InvalidTrialOutcome);
    }
    (0..value.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&value[index..index + 2], 16)
                .map_err(|_| UpdateError::InvalidTrialOutcome)
        })
        .collect()
}

fn acquire_writer_lock(path: &Path, owner_uid: u32) -> Result<File, UpdateError> {
    let parent = path.parent().ok_or(UpdateError::UnsafeJournal)?;
    fs::create_dir_all(parent)?;
    let parent_metadata = fs::metadata(parent)?;
    if !parent_metadata.is_dir()
        || parent_metadata.uid() != owner_uid
        || parent_metadata.mode() & 0o077 != 0
    {
        return Err(UpdateError::UnsafeJournal);
    }
    let lock_path = path.with_extension("lock");
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options.open(lock_path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(UpdateError::UnsafeJournal);
    }
    // SAFETY: `file` owns a live descriptor for the stable lock file.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EWOULDBLOCK)
            || error.raw_os_error() == Some(libc::EAGAIN)
        {
            return Err(UpdateError::WriterLocked);
        }
        return Err(UpdateError::Io(error));
    }
    Ok(file)
}

fn open_private_journal(path: &Path, owner_uid: u32) -> Result<File, UpdateError> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options.open(path)?;
    let md = file.metadata()?;
    if !md.is_file() || md.uid() != owner_uid || md.mode() & 0o077 != 0 {
        return Err(UpdateError::UnsafeJournal);
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generation::{GenerationEnvelope, PqcGenerationIntent, ML_DSA_65_PUBLIC_KEY_BYTES};
    use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
    use ed25519_dalek::SigningKey;
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn setup(label: &str) -> (PathBuf, PathBuf, SigningKey) {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ozma-update-txn-{}-{nonce}-{label}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let key = SigningKey::from_bytes(&[19; 32]);
        (dir.join("journal.json"), dir, key)
    }

    fn intent(dir: &Path, id: &str, bytes: &[u8], key: &SigningKey) -> GenerationEnvelope {
        let artifact = dir.join(format!("{id}.bin"));
        fs::write(&artifact, bytes).unwrap();
        let mut intent = PqcGenerationIntent {
            version: 2,
            signature_algorithm: "ml-dsa-65-v1".into(),
            signer_key_id: String::new(),
            generation_id: id.into(),
            rollback_index: 1,
            artifact_path: artifact.display().to_string(),
            artifact_sha256: format!("{:x}", Sha256::digest(bytes)),
            signature_hex: String::new(),
        };
        intent
            .sign_with_seed(key.verifying_key().as_bytes())
            .unwrap();
        intent.into()
    }

    fn pqc_intent(dir: &Path, id: &str, bytes: &[u8], seed: &[u8; 32]) -> PqcGenerationIntent {
        let artifact = dir.join(format!("{id}.bin"));
        fs::write(&artifact, bytes).unwrap();
        let mut intent = PqcGenerationIntent {
            version: 2,
            signature_algorithm: "ml-dsa-65-v1".into(),
            signer_key_id: String::new(),
            generation_id: id.into(),
            rollback_index: 1,
            artifact_path: artifact.display().to_string(),
            artifact_sha256: format!("{:x}", Sha256::digest(bytes)),
            signature_hex: String::new(),
        };
        intent.sign_with_seed(seed).unwrap();
        intent
    }

    fn root_generation_policy(dir: &Path, algorithm: &str, public_key: &[u8]) -> PathBuf {
        let path = dir.join("core-generation-trust.json");
        let config = serde_json::json!({
            "format": 1,
            "algorithm": algorithm,
            "key_id": PqcGenerationIntent::signer_key_id(public_key),
            "public_key_hex": hex(public_key),
        });
        fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    fn signed_outcome(
        transaction: &UpdateTransaction,
        trial: &GenerationEnvelope,
        boot_attempt_id: &str,
        decision: TrialOutcomeDecision,
        key: &SigningKey,
    ) -> TrialOutcomeAttestation {
        let mut outcome = TrialOutcomeAttestation {
            version: 2,
            signature_algorithm: Some("ml-dsa-65-v1".into()),
            signer_key_id: Some(String::new()),
            based_on_revision: transaction.revision(),
            generation_id: trial.generation_id.clone(),
            artifact_sha256: trial.artifact_sha256.clone(),
            boot_attempt_id: boot_attempt_id.into(),
            decision,
            signature_hex: String::new(),
        };
        let mut seed = *key.verifying_key().as_bytes();
        seed[0] ^= 0xa5;
        outcome.sign_with_ml_dsa_seed(&seed).unwrap();
        outcome
    }

    fn resign_outcome(outcome: &mut TrialOutcomeAttestation, key: &SigningKey) {
        let mut seed = *key.verifying_key().as_bytes();
        seed[0] ^= 0xa5;
        outcome.sign_with_ml_dsa_seed(&seed).unwrap();
    }

    fn test_trust(public_key: [u8; 32]) -> UpdateTrust {
        let mut outcome_seed = public_key;
        outcome_seed[0] ^= 0xa5;
        let generation = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &public_key).unwrap();
        let outcome = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &outcome_seed).unwrap();
        UpdateTrust::with_outcome_signer(
            GenerationTrustKey::MlDsa65(generation.public_key().as_ref().to_vec()),
            TrialOutcomeTrustKey::MlDsa65(outcome.public_key().as_ref().to_vec()),
        )
    }

    fn initialize(
        path: &Path,
        owner: u32,
        public_key: [u8; 32],
        active: impl Into<GenerationEnvelope>,
        recovery: impl Into<GenerationEnvelope>,
    ) -> Result<UpdateTransaction, UpdateError> {
        UpdateTransaction::initialize_with_trust(
            path,
            owner,
            test_trust(public_key),
            active,
            recovery,
        )
    }

    fn open(
        path: &Path,
        owner: u32,
        public_key: [u8; 32],
    ) -> Result<UpdateTransaction, UpdateError> {
        UpdateTransaction::open_with_trust(path, owner, test_trust(public_key))
    }

    const UPDATE_CRASH_CHILD_DIR: &str = "OZMA_UPDATE_CRASH_CHILD_DIR";
    const UPDATE_CRASH_CHILD_BOUNDARY: &str = "OZMA_UPDATE_CRASH_CHILD_BOUNDARY";
    const UPDATE_CRASH_CHILD_ACTION: &str = "OZMA_UPDATE_CRASH_CHILD_ACTION";

    fn persist_crash_at(
        transaction: &UpdateTransaction,
        boundary: &str,
    ) -> Result<(), UpdateError> {
        transaction.persist_with_crash_hook(|cut| {
            if format!("{cut:?}") == boundary {
                // Skip Rust cleanup and file-handle destructors to model
                // abrupt process death at a publication boundary.
                unsafe { libc::_exit(77) }
            }
        })
    }

    #[test]
    fn update_transaction_crash_child() {
        let Some(dir) = std::env::var_os(UPDATE_CRASH_CHILD_DIR) else {
            return;
        };
        let dir = PathBuf::from(dir);
        let boundary = std::env::var(UPDATE_CRASH_CHILD_BOUNDARY).unwrap();
        let action = std::env::var(UPDATE_CRASH_CHILD_ACTION).unwrap_or_else(|_| "begin".into());
        let path = dir.join("journal.json");
        let owner = unsafe { libc::geteuid() };
        let key = SigningKey::from_bytes(&[19; 32]);
        let candidate = intent(&dir, "candidate", b"candidate", &key);
        let mut transaction = open(&path, owner, key.verifying_key().to_bytes()).unwrap();
        let result = match action.as_str() {
            "begin" => transaction.begin_trial_with(candidate, |transaction| {
                persist_crash_at(transaction, &boundary)
            }),
            "commit" => transaction
                .commit_trial_with(true, |transaction| persist_crash_at(transaction, &boundary)),
            "rollback" => transaction
                .rollback_trial_with(true, |transaction| persist_crash_at(transaction, &boundary)),
            "approve" | "reject" => {
                let trial = transaction
                    .journal
                    .trial
                    .clone()
                    .expect("outcome crash fixture requires a pending trial");
                let decision = if action == "approve" {
                    TrialOutcomeDecision::HealthApproved
                } else {
                    TrialOutcomeDecision::HealthRejected
                };
                let outcome =
                    signed_outcome(&transaction, &trial, "crash-cut-attempt", decision, &key);
                transaction.apply_trial_outcome_with(outcome, |transaction| {
                    persist_crash_at(transaction, &boundary)
                })
            }
            _ => panic!("unknown update crash child action: {action}"),
        };
        panic!("crash child reached normal completion: {result:?}");
    }

    #[test]
    fn subprocess_crash_cuts_reopen_old_or_published_journal() {
        use std::process::Command;

        for (boundary, published) in [
            ("TempWrite", false),
            ("TempSync", false),
            ("Rename", true),
            ("ParentSync", true),
        ] {
            let (path, dir, key) = setup(boundary);
            let active = intent(&dir, "active", b"active", &key);
            let recovery = intent(&dir, "recovery", b"recovery", &key);
            let owner = unsafe { libc::geteuid() };
            drop(
                initialize(
                    &path,
                    owner,
                    key.verifying_key().to_bytes(),
                    active,
                    recovery,
                )
                .unwrap(),
            );

            let status = Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg("update_transaction::tests::update_transaction_crash_child")
                .env(UPDATE_CRASH_CHILD_DIR, &dir)
                .env(UPDATE_CRASH_CHILD_BOUNDARY, boundary)
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(77), "{boundary}: {status}");

            let reopened = open(&path, owner, key.verifying_key().to_bytes()).unwrap();
            assert_eq!(
                reopened.revision(),
                if published { 2 } else { 1 },
                "{boundary}"
            );
            assert_eq!(
                reopened.trial_generation(),
                published.then_some("candidate"),
                "{boundary}"
            );
            drop(reopened);

            let leftovers: Vec<_> = fs::read_dir(&dir)
                .unwrap()
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| name.ends_with(".tmp"))
                .collect();
            assert!(leftovers.is_empty(), "{boundary}: {leftovers:?}");
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn subprocess_trial_resolution_cuts_reopen_old_or_resolved_state() {
        use std::process::Command;

        for action in ["commit", "rollback"] {
            for (boundary, published) in [
                ("TempWrite", false),
                ("TempSync", false),
                ("Rename", true),
                ("ParentSync", true),
            ] {
                let label = format!("resolution-{action}-{boundary}");
                let (path, dir, key) = setup(&label);
                let active = intent(&dir, "active", b"active", &key);
                let recovery = intent(&dir, "recovery", b"recovery", &key);
                let candidate = intent(&dir, "candidate", b"candidate", &key);
                let owner = unsafe { libc::geteuid() };
                let pinned_key = key.verifying_key().to_bytes();
                let mut transaction =
                    initialize(&path, owner, pinned_key, active, recovery).unwrap();
                transaction.begin_trial(candidate).unwrap();
                drop(transaction);

                let status = Command::new(std::env::current_exe().unwrap())
                    .arg("--exact")
                    .arg("update_transaction::tests::update_transaction_crash_child")
                    .env(UPDATE_CRASH_CHILD_DIR, &dir)
                    .env(UPDATE_CRASH_CHILD_BOUNDARY, boundary)
                    .env(UPDATE_CRASH_CHILD_ACTION, action)
                    .status()
                    .unwrap();
                assert_eq!(status.code(), Some(77), "{action}/{boundary}: {status}");

                let reopened = open(&path, owner, pinned_key).unwrap();
                assert_eq!(
                    reopened.revision(),
                    if published { 3 } else { 2 },
                    "{action}/{boundary}"
                );
                let expected_active = if published && action == "commit" {
                    "candidate"
                } else {
                    "active"
                };
                assert_eq!(reopened.active_generation(), expected_active);
                let expected_trial = if published { None } else { Some("candidate") };
                assert_eq!(reopened.trial_generation(), expected_trial);
                let expected_order = if published && action == "commit" {
                    vec![
                        BootCandidate::Active {
                            generation_id: "candidate".into(),
                        },
                        BootCandidate::Recovery {
                            generation_id: "recovery".into(),
                        },
                    ]
                } else if published {
                    vec![
                        BootCandidate::Active {
                            generation_id: "active".into(),
                        },
                        BootCandidate::Recovery {
                            generation_id: "recovery".into(),
                        },
                    ]
                } else {
                    vec![
                        BootCandidate::Trial {
                            generation_id: "candidate".into(),
                        },
                        BootCandidate::Active {
                            generation_id: "active".into(),
                        },
                        BootCandidate::Recovery {
                            generation_id: "recovery".into(),
                        },
                    ]
                };
                assert_eq!(reopened.development_candidate_order(), expected_order);
                drop(reopened);

                let leftovers: Vec<_> = fs::read_dir(&dir)
                    .unwrap()
                    .filter_map(Result::ok)
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .filter(|name| name.ends_with(".tmp"))
                    .collect();
                assert!(leftovers.is_empty(), "{action}/{boundary}: {leftovers:?}");
                fs::remove_dir_all(dir).unwrap();
            }
        }
    }

    #[test]
    fn subprocess_signed_trial_outcome_cuts_reopen_old_or_atomic_resolution() {
        use std::process::Command;

        for action in ["approve", "reject"] {
            for (boundary, published) in [
                ("TempWrite", false),
                ("TempSync", false),
                ("Rename", true),
                ("ParentSync", true),
            ] {
                let label = format!("signed-outcome-{action}-{boundary}");
                let (path, dir, key) = setup(&label);
                let active = intent(&dir, "active", b"active", &key);
                let recovery = intent(&dir, "recovery", b"recovery", &key);
                let candidate = intent(&dir, "candidate", b"candidate", &key);
                let owner = unsafe { libc::geteuid() };
                let pinned_key = key.verifying_key().to_bytes();
                let mut transaction =
                    initialize(&path, owner, pinned_key, active, recovery).unwrap();
                transaction.begin_trial(candidate).unwrap();
                drop(transaction);

                let status = Command::new(std::env::current_exe().unwrap())
                    .arg("--exact")
                    .arg("update_transaction::tests::update_transaction_crash_child")
                    .env(UPDATE_CRASH_CHILD_DIR, &dir)
                    .env(UPDATE_CRASH_CHILD_BOUNDARY, boundary)
                    .env(UPDATE_CRASH_CHILD_ACTION, action)
                    .status()
                    .unwrap();
                assert_eq!(status.code(), Some(77), "{action}/{boundary}: {status}");

                let reopened = open(&path, owner, pinned_key).unwrap();
                assert_eq!(
                    reopened.revision(),
                    if published { 3 } else { 2 },
                    "{action}/{boundary}"
                );
                let outcome = reopened.last_trial_outcome();
                if published {
                    let outcome = outcome.expect("published outcome must survive reopen");
                    assert_eq!(outcome.generation_id, "candidate");
                    assert_eq!(outcome.based_on_revision, 2);
                    assert_eq!(outcome.boot_attempt_id, "crash-cut-attempt");
                    assert_eq!(
                        outcome.decision,
                        if action == "approve" {
                            TrialOutcomeDecision::HealthApproved
                        } else {
                            TrialOutcomeDecision::HealthRejected
                        }
                    );
                } else {
                    assert!(outcome.is_none(), "{action}/{boundary}");
                }

                let approved = published && action == "approve";
                assert_eq!(
                    reopened.active_generation(),
                    if approved { "candidate" } else { "active" }
                );
                assert_eq!(
                    reopened.trial_generation(),
                    (!published).then_some("candidate")
                );
                let expected_order = if !published {
                    vec![
                        BootCandidate::Trial {
                            generation_id: "candidate".into(),
                        },
                        BootCandidate::Active {
                            generation_id: "active".into(),
                        },
                        BootCandidate::Recovery {
                            generation_id: "recovery".into(),
                        },
                    ]
                } else {
                    vec![
                        BootCandidate::Active {
                            generation_id: if approved { "candidate" } else { "active" }.into(),
                        },
                        BootCandidate::Recovery {
                            generation_id: "recovery".into(),
                        },
                    ]
                };
                assert_eq!(reopened.development_candidate_order(), expected_order);
                drop(reopened);

                let leftovers: Vec<_> = fs::read_dir(&dir)
                    .unwrap()
                    .filter_map(Result::ok)
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .filter(|name| name.ends_with(".tmp"))
                    .collect();
                assert!(leftovers.is_empty(), "{action}/{boundary}: {leftovers:?}");
                fs::remove_dir_all(dir).unwrap();
            }
        }
    }

    #[test]
    fn reopen_rejects_signed_trial_outcomes_inconsistent_with_latest_transition() {
        for variant in [
            "revision-not-before-commit",
            "approval-not-promoted",
            "rejection-target-is-active",
        ] {
            let (path, dir, key) = setup(variant);
            let active = intent(&dir, "active", b"active", &key);
            let recovery = intent(&dir, "recovery", b"recovery", &key);
            let candidate = intent(&dir, "candidate", b"candidate", &key);
            let owner = unsafe { libc::geteuid() };
            let mut transaction = initialize(
                &path,
                owner,
                key.verifying_key().to_bytes(),
                active.clone(),
                recovery,
            )
            .unwrap();
            transaction.begin_trial(candidate.clone()).unwrap();
            let outcome = signed_outcome(
                &transaction,
                &candidate,
                "valid-attempt",
                TrialOutcomeDecision::HealthRejected,
                &key,
            );
            transaction.apply_trial_outcome(outcome).unwrap();
            drop(transaction);

            let mut journal: serde_json::Value =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            let mut outcome: TrialOutcomeAttestation =
                serde_json::from_value(journal["last_trial_outcome"].clone()).unwrap();
            match variant {
                "revision-not-before-commit" => {
                    outcome.based_on_revision = 3;
                }
                "approval-not-promoted" => {
                    outcome.decision = TrialOutcomeDecision::HealthApproved;
                }
                "rejection-target-is-active" => {
                    outcome.generation_id = active.generation_id.clone();
                    outcome.artifact_sha256 = active.artifact_sha256.clone();
                }
                _ => unreachable!(),
            }
            resign_outcome(&mut outcome, &key);
            journal["last_trial_outcome"] = serde_json::to_value(outcome).unwrap();
            fs::write(&path, serde_json::to_vec(&journal).unwrap()).unwrap();

            assert!(
                matches!(
                    open(&path, owner, key.verifying_key().to_bytes()),
                    Err(UpdateError::InvalidJournal)
                ),
                "{variant}"
            );
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn reopening_reclaims_only_orphan_temps_for_that_journal() {
        let (path, dir, key) = setup("orphan-temp-reclaim");
        let other_path = dir.join("other-journal.json");
        let active = intent(&dir, "active", b"active", &key);
        let recovery = intent(&dir, "recovery", b"recovery", &key);
        let owner = unsafe { libc::geteuid() };
        drop(
            initialize(
                &path,
                owner,
                key.verifying_key().to_bytes(),
                active.clone(),
                recovery.clone(),
            )
            .unwrap(),
        );
        drop(
            initialize(
                &other_path,
                owner,
                key.verifying_key().to_bytes(),
                active,
                recovery,
            )
            .unwrap(),
        );

        let orphan = dir.join(format!("{}stale-1.tmp", update_temp_prefix(&path)));
        let other_orphan = dir.join(format!("{}stale-2.tmp", update_temp_prefix(&other_path)));
        fs::write(&orphan, b"interrupted publication").unwrap();
        fs::write(&other_orphan, b"another journal's publication").unwrap();
        fs::set_permissions(&orphan, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&other_orphan, fs::Permissions::from_mode(0o600)).unwrap();

        let reopened = open(&path, owner, key.verifying_key().to_bytes()).unwrap();
        assert_eq!(reopened.revision(), 1);
        assert!(!orphan.exists());
        assert!(other_orphan.exists());
        drop(reopened);

        let reopened_other = open(&other_path, owner, key.verifying_key().to_bytes()).unwrap();
        assert_eq!(reopened_other.revision(), 1);
        assert!(!other_orphan.exists());
        drop(reopened_other);
        fs::remove_dir_all(dir).unwrap();
    }

    #[derive(Deserialize)]
    struct TrialOutcomeVector {
        format: u32,
        signing_domain: String,
        profile: String,
        algorithm: String,
        registry_id: String,
        suite_byte: u8,
        public_key_hex: String,
        outcome: TrialOutcomeAttestation,
        expected_signed_message_sha256: String,
    }

    #[test]
    fn shared_ml_dsa_trial_outcome_a6_vector_verifies_and_is_domain_separated() {
        let vector: TrialOutcomeVector = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/trial-outcome-ml-dsa-65-v2.json"
        ))
        .unwrap();
        assert_eq!(vector.format, 1);
        assert_eq!(vector.signing_domain, "trial-outcome");
        assert_eq!(vector.profile, ML_DSA_65_TRIAL_OUTCOME_PROFILE_ID);
        assert_eq!(vector.algorithm, "ml-dsa-65-v1");
        assert_eq!(vector.registry_id, "ml-dsa-65");
        assert_eq!(vector.suite_byte, 2);

        let public_key = decode_hex_bytes(&vector.public_key_hex).unwrap();
        let message = vector.outcome.signing_message().unwrap();
        assert_eq!(
            format!("{:x}", Sha256::digest(&message)),
            vector.expected_signed_message_sha256
        );
        vector.outcome.verify_with_ml_dsa_key(&public_key).unwrap();

        let mut tampered = vector.outcome.clone();
        tampered.boot_attempt_id.push_str("-tampered");
        assert!(matches!(
            tampered.verify_with_ml_dsa_key(&public_key),
            Err(UpdateError::InvalidTrialOutcome)
        ));

        let core_generation_prefix = b"OZMAOS-CORE-GENERATION\0v2\0";
        let trial_outcome_prefix = b"OZMAOS-TRIAL-OUTCOME\0v2\0";
        assert!(message.starts_with(trial_outcome_prefix));
        let mut wrong_domain_message = core_generation_prefix.to_vec();
        wrong_domain_message.extend_from_slice(&message[trial_outcome_prefix.len()..]);
        assert!(UnparsedPublicKey::new(&ML_DSA_65, &public_key)
            .verify(
                &wrong_domain_message,
                &decode_hex_bytes(&vector.outcome.signature_hex).unwrap()
            )
            .is_err());
        let publisher_domain = b"OZMAOS-PORTABLE-APP-MANIFEST\0v3\0";
        let mut wrong_publisher_domain_message = publisher_domain.to_vec();
        wrong_publisher_domain_message.extend_from_slice(&message[trial_outcome_prefix.len()..]);
        assert!(UnparsedPublicKey::new(&ML_DSA_65, &public_key)
            .verify(
                &wrong_publisher_domain_message,
                &decode_hex_bytes(&vector.outcome.signature_hex).unwrap()
            )
            .is_err());
    }

    #[test]
    fn trial_is_durable_and_commit_or_rollback_is_explicit() {
        let (path, dir, key) = setup("durable");
        let active = intent(&dir, "active", b"A", &key);
        let recovery = intent(&dir, "recovery", b"R", &key);
        let candidate = intent(&dir, "candidate", b"B", &key);
        let owner = unsafe { libc::geteuid() };
        let mut transaction = initialize(
            &path,
            owner,
            key.verifying_key().to_bytes(),
            active,
            recovery,
        )
        .unwrap();
        assert_eq!(transaction.begin_trial(candidate).unwrap(), 2);
        drop(transaction);
        let mut transaction = open(&path, owner, key.verifying_key().to_bytes()).unwrap();
        assert_eq!(transaction.trial_generation(), Some("candidate"));
        assert_eq!(transaction.active_generation(), "active");
        assert_eq!(
            transaction.commit_trial(false).unwrap_err().to_string(),
            "update journal is invalid"
        );
        assert_eq!(transaction.commit_trial(true).unwrap(), 3);
        assert_eq!(transaction.active_generation(), "candidate");
        assert_eq!(transaction.trial_generation(), None);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn ml_dsa_generation_envelopes_survive_ab_journal_trial_and_reopen() {
        let (path, dir, _legacy_outcome_key) = setup("ml-dsa-journal");
        let seed = [0x61; 32];
        let signing_key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed).unwrap();
        let outcome_seed = [0x63; 32];
        let outcome_signing_key =
            PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &outcome_seed).unwrap();
        assert_eq!(
            signing_key.public_key().as_ref().len(),
            ML_DSA_65_PUBLIC_KEY_BYTES
        );
        let generation_policy =
            root_generation_policy(&dir, "ml-dsa-65-v1", signing_key.public_key().as_ref());
        let outcome_trust =
            TrialOutcomeTrustKey::MlDsa65(outcome_signing_key.public_key().as_ref().to_vec());
        let owner = unsafe { libc::geteuid() };
        let active = pqc_intent(&dir, "active-pqc", b"active", &seed);
        let recovery = pqc_intent(&dir, "recovery-pqc", b"recovery", &seed);
        let candidate = pqc_intent(&dir, "candidate-pqc", b"candidate", &seed);
        let mut transaction = UpdateTransaction::initialize_with_root_generation_policy(
            &path,
            owner,
            &generation_policy,
            outcome_trust.clone(),
            active,
            recovery,
        )
        .unwrap();
        assert_eq!(transaction.begin_trial(candidate).unwrap(), 2);
        drop(transaction);

        let mut reopened = UpdateTransaction::open_with_root_generation_policy(
            &path,
            owner,
            &generation_policy,
            outcome_trust.clone(),
        )
        .unwrap();
        assert_eq!(reopened.trial_generation(), Some("candidate-pqc"));
        let trial = reopened
            .development_candidate_descriptors()
            .unwrap()
            .into_iter()
            .find_map(|(candidate, descriptor)| {
                matches!(candidate, BootCandidate::Trial { .. }).then_some(descriptor)
            })
            .unwrap();
        let mut outcome = TrialOutcomeAttestation {
            version: 1,
            signature_algorithm: None,
            signer_key_id: None,
            based_on_revision: reopened.revision(),
            generation_id: trial.generation_id.clone(),
            artifact_sha256: trial.artifact_sha256.clone(),
            boot_attempt_id: "pqc-trial-attempt".into(),
            decision: TrialOutcomeDecision::HealthApproved,
            signature_hex: String::new(),
        };
        assert_eq!(
            outcome.sign_with_ml_dsa_seed(&outcome_seed).unwrap().len(),
            1952
        );
        assert_eq!(reopened.apply_trial_outcome(outcome).unwrap(), 3);
        assert_eq!(reopened.active_generation(), "candidate-pqc");
        assert!(reopened.active_intent().signature_algorithm == "ml-dsa-65-v1");
        drop(reopened);

        let reopened = UpdateTransaction::open_with_root_generation_policy(
            &path,
            owner,
            &generation_policy,
            outcome_trust.clone(),
        )
        .unwrap();
        let receipt = reopened.last_trial_outcome().unwrap();
        assert_eq!(receipt.version, 2);
        assert_eq!(receipt.signature_algorithm.as_deref(), Some("ml-dsa-65-v1"));
        assert!(receipt
            .signer_key_id
            .as_deref()
            .unwrap()
            .starts_with("core-trial-outcome-"));
        assert_eq!(reopened.active_generation(), "candidate-pqc");
        drop(reopened);
        let wrong_outcome_key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[0x64; 32]).unwrap();
        let wrong_pqc_trust = UpdateTrust::with_outcome_signer(
            CoreGenerationTrustPolicy::load(&generation_policy, owner)
                .unwrap()
                .trust_key()
                .clone(),
            TrialOutcomeTrustKey::MlDsa65(wrong_outcome_key.public_key().as_ref().to_vec()),
        );
        assert!(matches!(
            UpdateTransaction::open_with_trust(&path, owner, wrong_pqc_trust),
            Err(UpdateError::InvalidTrialOutcome)
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn journal_reopen_rejects_legacy_ed25519_generation_envelopes() {
        let (path, dir, key) = setup("legacy-generation-reopen");
        let legacy = serde_json::json!({
            "version": 1,
            "generation_id": "legacy-generation",
            "artifact_path": dir.join("legacy.efi").display().to_string(),
            "artifact_sha256": "0".repeat(64),
            "signature_hex": "0".repeat(128),
        });
        let journal = serde_json::json!({
            "format": JOURNAL_FORMAT,
            "revision": 1,
            "active": legacy,
            "trial": null,
            "recovery": {
                "version": 1,
                "generation_id": "legacy-recovery",
                "artifact_path": dir.join("recovery.efi").display().to_string(),
                "artifact_sha256": "0".repeat(64),
                "signature_hex": "0".repeat(128),
            },
            "last_trial_outcome": null,
        });
        fs::write(&path, serde_json::to_vec(&journal).unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let err = match open(
            &path,
            unsafe { libc::geteuid() },
            key.verifying_key().to_bytes(),
        ) {
            Ok(_) => panic!("legacy journal unexpectedly opened"),
            Err(error) => error,
        };
        assert!(matches!(err, UpdateError::InvalidJournal));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn legacy_ed25519_trial_outcome_is_rejected_by_ml_dsa_outcome_trust() {
        let (_, dir, key) = setup("legacy-outcome-reject");
        let trial = intent(&dir, "trial", b"trial", &key);
        let mut outcome = TrialOutcomeAttestation {
            version: 1,
            signature_algorithm: None,
            signer_key_id: None,
            based_on_revision: 1,
            generation_id: trial.generation_id,
            artifact_sha256: trial.artifact_sha256,
            boot_attempt_id: "legacy-attempt".into(),
            decision: TrialOutcomeDecision::HealthRejected,
            signature_hex: String::new(),
        };
        outcome.sign_with_key(&key).unwrap();
        let trust = test_trust(key.verifying_key().to_bytes());
        assert!(matches!(
            outcome.verify_with_trust(&trust.trial_outcome_signer),
            Err(UpdateError::InvalidTrialOutcome)
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pre_rename_publication_cuts_roll_back_and_allow_exact_retry() {
        for (label, failed_boundary) in [
            ("before-write", PersistBoundary::TempWrite),
            ("before-file-sync", PersistBoundary::TempSync),
            ("before-rename", PersistBoundary::Rename),
        ] {
            let (path, dir, key) = setup(label);
            let active = intent(&dir, "active", b"A", &key);
            let recovery = intent(&dir, "recovery", b"R", &key);
            let candidate = intent(&dir, "candidate", b"B", &key);
            let owner = unsafe { libc::geteuid() };
            let mut transaction = initialize(
                &path,
                owner,
                key.verifying_key().to_bytes(),
                active,
                recovery,
            )
            .unwrap();

            let result = transaction.mutate_with(
                |journal| journal.trial = Some(candidate.clone()),
                |transaction| {
                    transaction.persist_with_boundary_hook(
                        |boundary| {
                            if boundary == failed_boundary {
                                Err(io::Error::other("injected pre-rename failure"))
                            } else {
                                Ok(())
                            }
                        },
                        |_| Ok(()),
                    )
                },
            );
            assert!(matches!(result, Err(UpdateError::Io(_))), "{label}");
            assert_eq!(transaction.revision(), 1, "{label}");
            assert_eq!(transaction.trial_generation(), None, "{label}");

            drop(transaction);
            let mut reopened = open(&path, owner, key.verifying_key().to_bytes()).unwrap();
            assert_eq!(reopened.revision(), 1, "{label}");
            assert_eq!(reopened.trial_generation(), None, "{label}");
            assert_eq!(reopened.begin_trial(candidate).unwrap(), 2, "{label}");

            let leftovers: Vec<_> = fs::read_dir(&dir)
                .unwrap()
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| name.ends_with(".tmp"))
                .collect();
            assert!(leftovers.is_empty(), "{label}: {leftovers:?}");
            drop(reopened);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn persistent_update_journal_rejects_second_writer_until_owner_drops_lock() {
        let (path, dir, key) = setup("single-writer");
        let active = intent(&dir, "active", b"A", &key);
        let recovery = intent(&dir, "recovery", b"R", &key);
        let owner = unsafe { libc::geteuid() };
        let pinned_key = key.verifying_key().to_bytes();
        let transaction =
            initialize(&path, owner, pinned_key, active.clone(), recovery.clone()).unwrap();

        assert!(matches!(
            open(&path, owner, pinned_key),
            Err(UpdateError::WriterLocked)
        ));
        assert!(matches!(
            initialize(&path, owner, pinned_key, active, recovery),
            Err(UpdateError::WriterLocked)
        ));
        drop(transaction);

        let reopened = open(&path, owner, pinned_key).unwrap();
        assert!(matches!(
            open(&path, owner, pinned_key),
            Err(UpdateError::WriterLocked)
        ));
        drop(reopened);
        assert!(open(&path, owner, pinned_key).is_ok());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn post_rename_sync_failure_reports_uncertain_and_keeps_published_revision() {
        let (path, dir, key) = setup("uncertain-commit");
        let active = intent(&dir, "active", b"A", &key);
        let recovery = intent(&dir, "recovery", b"R", &key);
        let candidate = intent(&dir, "candidate", b"B", &key);
        let owner = unsafe { libc::geteuid() };
        let mut transaction = initialize(
            &path,
            owner,
            key.verifying_key().to_bytes(),
            active,
            recovery,
        )
        .unwrap();

        let result = transaction.mutate_with(
            |journal| journal.trial = Some(candidate),
            |transaction| {
                transaction
                    .persist_with(|_| Err(io::Error::other("injected directory sync failure")))
            },
        );
        assert!(matches!(result, Err(UpdateError::CommitOutcomeUnknown)));
        assert_eq!(transaction.revision(), 2);
        assert_eq!(transaction.trial_generation(), Some("candidate"));
        assert!(matches!(
            transaction.commit_trial(true),
            Err(UpdateError::CommitOutcomeUnknown)
        ));
        assert_eq!(transaction.revision(), 2);
        assert_eq!(transaction.trial_generation(), Some("candidate"));

        drop(transaction);
        let mut reopened = open(&path, owner, key.verifying_key().to_bytes()).unwrap();
        assert_eq!(reopened.revision(), 2);
        assert_eq!(reopened.trial_generation(), Some("candidate"));
        assert_eq!(reopened.commit_trial(true).unwrap(), 3);
        assert_eq!(reopened.active_generation(), "candidate");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn staged_slot_intent_survives_update_journal_cut_and_reopen() {
        use crate::slot_stager::stage_signed_generation_envelope;
        use std::os::unix::fs::PermissionsExt;

        for (label, failed_boundary, uncertain) in [
            ("staged-before-rename", PersistBoundary::Rename, false),
            ("staged-after-rename", PersistBoundary::ParentSync, true),
        ] {
            let (path, dir, key) = setup(label);
            let active = intent(&dir, "active", b"A", &key);
            let recovery = intent(&dir, "recovery", b"R", &key);
            let source_intent = intent(&dir, "candidate", b"provisional candidate", &key);
            let slots = dir.join("slots");
            fs::create_dir(&slots).unwrap();
            fs::set_permissions(&slots, fs::Permissions::from_mode(0o700)).unwrap();
            let trust = test_trust(key.verifying_key().to_bytes());
            let staged = stage_signed_generation_envelope(
                &source_intent,
                &source_intent.artifact_path,
                &slots,
                &trust.generation_signer,
            )
            .unwrap();

            let owner = unsafe { libc::geteuid() };
            let pinned_key = key.verifying_key().to_bytes();
            let mut transaction = initialize(&path, owner, pinned_key, active, recovery).unwrap();
            let staged_intent = staged.intent.clone();
            let result = transaction.mutate_with(
                |journal| journal.trial = Some(staged_intent.clone()),
                |transaction| {
                    transaction.persist_with_boundary_hook(
                        |boundary| {
                            if boundary == failed_boundary {
                                Err(io::Error::other("injected staged-intent journal cut"))
                            } else {
                                Ok(())
                            }
                        },
                        |_| Ok(()),
                    )
                },
            );
            if uncertain {
                assert!(matches!(result, Err(UpdateError::CommitOutcomeUnknown)));
            } else {
                assert!(matches!(result, Err(UpdateError::Io(_))));
            }
            drop(transaction);

            let mut reopened = open(&path, owner, pinned_key).unwrap();
            if uncertain {
                assert_eq!(reopened.revision(), 2);
                assert_eq!(reopened.trial_generation(), Some("candidate"));
                // An exact retry is resolved by inspecting the committed staged
                // descriptor; issuing begin_trial again would duplicate it.
                assert!(matches!(
                    reopened.begin_trial(staged_intent.clone()),
                    Err(UpdateError::TrialAlreadyPending)
                ));
            } else {
                assert_eq!(reopened.revision(), 1);
                assert_eq!(reopened.trial_generation(), None);
                assert_eq!(reopened.begin_trial(staged_intent.clone()).unwrap(), 2);
            }
            let descriptors = reopened.development_candidate_descriptors().unwrap();
            let trial = descriptors
                .iter()
                .find(|(candidate, _)| matches!(candidate, BootCandidate::Trial { .. }))
                .map(|(_, descriptor)| descriptor)
                .unwrap();
            assert_eq!(trial.generation_id, staged_intent.generation_id);
            assert_eq!(trial.artifact_sha256, staged_intent.artifact_sha256);
            assert_eq!(trial.signature_hex, staged_intent.signature_hex);
            assert_eq!(Path::new(&trial.artifact_path), staged.path);
            test_trust(pinned_key)
                .generation_signer
                .verify(trial)
                .unwrap();
            assert_eq!(fs::read(&staged.path).unwrap(), b"provisional candidate");
            assert_eq!(
                fs::metadata(&staged.path).unwrap().permissions().mode() & 0o777,
                0o444
            );

            drop(reopened);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn signed_trial_health_approval_commits_and_survives_reopen() {
        let (path, dir, key) = setup("signed-outcome-approve");
        let active = intent(&dir, "active", b"A", &key);
        let recovery = intent(&dir, "recovery", b"R", &key);
        let candidate = intent(&dir, "candidate", b"B", &key);
        let owner = unsafe { libc::geteuid() };
        let mut transaction = initialize(
            &path,
            owner,
            key.verifying_key().to_bytes(),
            active,
            recovery,
        )
        .unwrap();
        transaction.begin_trial(candidate.clone()).unwrap();
        let outcome = signed_outcome(
            &transaction,
            &candidate,
            "boot-attempt-1",
            TrialOutcomeDecision::HealthApproved,
            &key,
        );
        let outcome_json = serde_json::to_value(&outcome).unwrap();
        let outcome_object = outcome_json.as_object().unwrap();
        assert_eq!(
            outcome_object.get("signature_algorithm").unwrap(),
            "ml-dsa-65-v1"
        );
        assert!(outcome_object
            .get("signer_key_id")
            .unwrap()
            .as_str()
            .unwrap()
            .starts_with("core-trial-outcome-"));
        assert_eq!(transaction.apply_trial_outcome(outcome).unwrap(), 3);
        assert_eq!(transaction.active_generation(), "candidate");
        assert_eq!(transaction.trial_generation(), None);
        assert_eq!(
            transaction.last_trial_outcome().unwrap().decision,
            TrialOutcomeDecision::HealthApproved
        );
        drop(transaction);

        let reopened = open(&path, owner, key.verifying_key().to_bytes()).unwrap();
        assert_eq!(reopened.active_generation(), "candidate");
        assert_eq!(reopened.trial_generation(), None);
        assert_eq!(
            reopened.last_trial_outcome().unwrap().boot_attempt_id,
            "boot-attempt-1"
        );
        drop(reopened);

        let mut journal: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let stored_outcome = journal["last_trial_outcome"].as_object().unwrap();
        assert_eq!(
            stored_outcome.get("signature_algorithm").unwrap(),
            "ml-dsa-65-v1"
        );
        assert!(stored_outcome
            .get("signer_key_id")
            .unwrap()
            .as_str()
            .unwrap()
            .starts_with("core-trial-outcome-"));
        journal["last_trial_outcome"]["decision"] = serde_json::json!("health_rejected");
        fs::write(&path, serde_json::to_vec(&journal).unwrap()).unwrap();
        assert!(matches!(
            open(&path, owner, key.verifying_key().to_bytes()),
            Err(UpdateError::InvalidTrialOutcome)
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn signed_trial_rejection_rolls_back_and_old_attempt_cannot_apply_again() {
        let (path, dir, key) = setup("signed-outcome-reject");
        let active = intent(&dir, "active", b"A", &key);
        let recovery = intent(&dir, "recovery", b"R", &key);
        let first = intent(&dir, "candidate-one", b"B", &key);
        let second = intent(&dir, "candidate-two", b"C", &key);
        let mut transaction = initialize(
            &path,
            unsafe { libc::geteuid() },
            key.verifying_key().to_bytes(),
            active,
            recovery,
        )
        .unwrap();
        transaction.begin_trial(first.clone()).unwrap();
        let stale = signed_outcome(
            &transaction,
            &first,
            "boot-attempt-2",
            TrialOutcomeDecision::HealthRejected,
            &key,
        );
        assert_eq!(transaction.apply_trial_outcome(stale.clone()).unwrap(), 3);
        assert_eq!(transaction.active_generation(), "active");
        assert_eq!(transaction.trial_generation(), None);
        drop(transaction);

        let mut transaction = open(
            &path,
            unsafe { libc::geteuid() },
            key.verifying_key().to_bytes(),
        )
        .unwrap();
        transaction.begin_trial(second.clone()).unwrap();
        drop(transaction);
        let mut transaction = open(
            &path,
            unsafe { libc::geteuid() },
            key.verifying_key().to_bytes(),
        )
        .unwrap();
        assert_eq!(transaction.revision(), 4);
        assert_eq!(transaction.trial_generation(), Some("candidate-two"));
        assert_eq!(
            transaction.last_trial_outcome().unwrap().generation_id,
            "candidate-one"
        );
        assert!(matches!(
            transaction.apply_trial_outcome(stale),
            Err(UpdateError::InvalidTrialOutcome)
        ));
        assert_eq!(transaction.trial_generation(), Some("candidate-two"));
        let current = signed_outcome(
            &transaction,
            &second,
            "boot-attempt-3",
            TrialOutcomeDecision::HealthRejected,
            &key,
        );
        assert_eq!(transaction.apply_trial_outcome(current).unwrap(), 5);
        assert_eq!(transaction.active_generation(), "active");
        assert_eq!(transaction.trial_generation(), None);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejected_trial_fallback_and_outcome_survive_reopen() {
        let (path, dir, key) = setup("rejected-outcome-reopen");
        let active = intent(&dir, "active", b"A", &key);
        let recovery = intent(&dir, "recovery", b"R", &key);
        let candidate = intent(&dir, "candidate", b"B", &key);
        let owner = unsafe { libc::geteuid() };
        let pinned_key = key.verifying_key().to_bytes();
        let mut transaction = initialize(&path, owner, pinned_key, active, recovery).unwrap();
        transaction.begin_trial(candidate.clone()).unwrap();

        let outcome = signed_outcome(
            &transaction,
            &candidate,
            "boot-attempt-interrupted-b",
            TrialOutcomeDecision::HealthRejected,
            &key,
        );
        assert_eq!(transaction.apply_trial_outcome(outcome.clone()).unwrap(), 3);
        assert_eq!(transaction.active_generation(), "active");
        assert_eq!(transaction.trial_generation(), None);
        drop(transaction);

        let reopened = open(&path, owner, pinned_key).unwrap();
        assert_eq!(reopened.revision(), 3);
        assert_eq!(reopened.active_generation(), "active");
        assert_eq!(reopened.trial_generation(), None);
        let persisted = reopened.last_trial_outcome().unwrap();
        assert_eq!(persisted, &outcome);
        assert_eq!(persisted.generation_id, "candidate");
        assert_eq!(persisted.artifact_sha256, candidate.artifact_sha256);
        assert_eq!(persisted.boot_attempt_id, "boot-attempt-interrupted-b");
        assert_eq!(persisted.decision, TrialOutcomeDecision::HealthRejected);
        assert_eq!(
            reopened.development_candidate_order(),
            vec![
                BootCandidate::Active {
                    generation_id: "active".into()
                },
                BootCandidate::Recovery {
                    generation_id: "recovery".into()
                },
            ]
        );
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn denied_rollback_leaves_trial_and_authorized_rollback_preserves_active() {
        let (path, dir, key) = setup("rollback");
        let active = intent(&dir, "active", b"A", &key);
        let recovery = intent(&dir, "recovery", b"R", &key);
        let candidate = intent(&dir, "candidate", b"B", &key);
        let mut transaction = initialize(
            &path,
            unsafe { libc::geteuid() },
            key.verifying_key().to_bytes(),
            active,
            recovery,
        )
        .unwrap();
        transaction.begin_trial(candidate).unwrap();
        assert!(transaction.rollback_trial(false).is_err());
        assert_eq!(transaction.trial_generation(), Some("candidate"));
        transaction.rollback_trial(true).unwrap();
        assert_eq!(transaction.active_generation(), "active");
        assert_eq!(transaction.trial_generation(), None);
        assert_eq!(
            transaction.development_candidate_order(),
            vec![
                BootCandidate::Active {
                    generation_id: "active".into()
                },
                BootCandidate::Recovery {
                    generation_id: "recovery".into()
                },
            ]
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_corruption_artifact_tampering_and_existing_initialization_target() {
        let (path, dir, key) = setup("tamper");
        let active = intent(&dir, "active", b"A", &key);
        let recovery = intent(&dir, "recovery", b"R", &key);
        let owner = unsafe { libc::geteuid() };
        let _ = initialize(
            &path,
            owner,
            key.verifying_key().to_bytes(),
            active,
            recovery,
        )
        .unwrap();
        assert!(matches!(
            initialize(
                &path,
                owner,
                key.verifying_key().to_bytes(),
                intent(&dir, "a2", b"A2", &key),
                intent(&dir, "r2", b"R2", &key)
            ),
            Err(UpdateError::UnsafeJournal)
        ));
        fs::write(&path, b"{corrupt").unwrap();
        assert!(matches!(
            open(&path, owner, key.verifying_key().to_bytes()),
            Err(UpdateError::InvalidJournal)
        ));
        fs::remove_dir_all(dir).unwrap();

        let (path, dir, key) = setup("artifact-tamper");
        let active = intent(&dir, "active", b"A", &key);
        let recovery = intent(&dir, "recovery", b"R", &key);
        let mut transaction = initialize(
            &path,
            owner,
            key.verifying_key().to_bytes(),
            active,
            recovery,
        )
        .unwrap();
        fs::write(dir.join("candidate.bin"), b"altered").unwrap();
        let mut candidate = intent(&dir, "candidate2", b"B", &key);
        candidate.artifact_path = dir.join("candidate.bin").display().to_string();
        assert!(matches!(
            transaction.begin_trial(candidate),
            Err(UpdateError::InvalidIntent(_))
        ));
        fs::remove_dir_all(dir).unwrap();
    }
}
