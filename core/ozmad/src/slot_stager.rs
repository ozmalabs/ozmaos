//! Development slot artifact publisher.
//!
//! It verifies a caller-pinned signed generation against bytes copied into a
//! private temporary file, then publishes the verified bytes atomically into
//! an already provisioned slot directory without replacing an existing slot.
//! It does not authorize keys, write boot metadata, enforce anti-rollback, or
//! establish trusted boot/update authority.

use crate::generation::{GenerationEnvelope, GenerationTrustKey, IntentError, MAX_ARTIFACT_BYTES};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn create_stage_temp(
    root: &Path,
    process_id: u32,
    sequence: &AtomicU64,
) -> io::Result<(File, PathBuf)> {
    // A process can leave a temporary file behind if it exits before cleanup.
    // Process IDs and the in-memory sequence can be reused after restart, so
    // treat stale-name collisions as occupied slots and keep looking.
    for _ in 0..128 {
        let next = sequence.fetch_add(1, Ordering::Relaxed);
        let path = root.join(format!(".stage-{process_id}-{next}.tmp"));
        let mut options = OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        match options.open(&path) {
            Ok(file) => return Ok((file, path)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a unique slot staging file",
    ))
}

#[derive(Debug)]
pub enum StageError {
    Io(io::Error),
    InvalidIntent(IntentError),
    UnsafeDirectory,
    UnsafeSource,
    ArtifactTooLarge,
    DigestMismatch,
    AlreadyExists,
    CommitOutcomeUnknown,
}

impl std::fmt::Display for StageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "slot publication I/O failed: {error}"),
            Self::InvalidIntent(error) => write!(f, "generation intent rejected: {error}"),
            Self::UnsafeDirectory => write!(f, "slot directory is unsafe"),
            Self::UnsafeSource => write!(f, "source artifact is not a regular file"),
            Self::ArtifactTooLarge => write!(f, "generation artifact exceeds size limit"),
            Self::DigestMismatch => write!(f, "copied generation digest does not match intent"),
            Self::AlreadyExists => write!(f, "generation slot already exists"),
            Self::CommitOutcomeUnknown => write!(
                f,
                "slot was published but directory sync failed; inspect it before retrying"
            ),
        }
    }
}
impl std::error::Error for StageError {}
impl From<io::Error> for StageError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}
impl From<IntentError> for StageError {
    fn from(value: IntentError) -> Self {
        Self::InvalidIntent(value)
    }
}

#[derive(Debug, Clone)]
pub struct StagedArtifact<T = GenerationEnvelope> {
    pub generation_id: String,
    pub artifact_sha256: String,
    pub bytes: u64,
    pub path: PathBuf,
    /// Same signed statement rebound to its published local artifact path.
    pub intent: T,
}

/// Copy, verify, and atomically publish an algorithm-tagged signed generation
/// envelope. Both the source descriptor and the exact copied file are checked
/// with the caller-selected algorithm trust key before publication.
pub fn stage_signed_generation_envelope(
    intent: &GenerationEnvelope,
    source: impl AsRef<Path>,
    slot_dir: impl AsRef<Path>,
    signer: &GenerationTrustKey,
) -> Result<StagedArtifact<GenerationEnvelope>, StageError> {
    let source = source.as_ref();
    let source_meta = fs::symlink_metadata(source).map_err(StageError::Io)?;
    if source_meta.file_type().is_symlink() || !source_meta.is_file() {
        return Err(StageError::UnsafeSource);
    }
    if source_meta.len() > MAX_ARTIFACT_BYTES {
        return Err(StageError::ArtifactTooLarge);
    }

    let root = slot_dir.as_ref();
    let root_meta = fs::symlink_metadata(root).map_err(StageError::Io)?;
    if root_meta.file_type().is_symlink()
        || !root_meta.is_dir()
        || root_meta.uid() != unsafe { libc::geteuid() }
        || root_meta.mode() & 0o077 != 0
    {
        return Err(StageError::UnsafeDirectory);
    }
    // This validates all descriptor fields before using generation_id in a
    // destination path, and checks the signed source as an early rejection.
    signer.verify(intent)?;
    let root = fs::canonicalize(root).map_err(StageError::Io)?;
    let final_path = root.join(format!("{}.efi", intent.generation_id));
    if fs::symlink_metadata(&final_path).is_ok() {
        return Err(StageError::AlreadyExists);
    }

    let mut input_options = OpenOptions::new();
    input_options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let mut input = input_options.open(source)?;
    if !input.metadata()?.is_file() {
        return Err(StageError::UnsafeSource);
    }
    let (mut output, temp_path) = create_stage_temp(&root, std::process::id(), &TEMP_SEQUENCE)?;
    let result = (|| {
        let mut hasher = Sha256::new();
        let mut copied = 0u64;
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let count = input.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            copied = copied
                .checked_add(count as u64)
                .ok_or(StageError::ArtifactTooLarge)?;
            if copied > MAX_ARTIFACT_BYTES {
                return Err(StageError::ArtifactTooLarge);
            }
            hasher.update(&buffer[..count]);
            output.write_all(&buffer[..count])?;
        }
        if copied != source_meta.len() {
            return Err(StageError::UnsafeSource);
        }
        let digest = format!("{:x}", hasher.finalize());
        if !digest.eq_ignore_ascii_case(&intent.artifact_sha256) {
            return Err(StageError::DigestMismatch);
        }
        output.sync_all()?;
        drop(output);

        // The signed statement binds generation and digest, not its staging
        // pathname. Verify the exact copied file before publishing it.
        let mut staged_intent = intent.clone();
        staged_intent.artifact_path = temp_path.to_string_lossy().into_owned();
        let report = signer.verify(&staged_intent)?;
        fs::set_permissions(&temp_path, fs::Permissions::from_mode(0o444))?;

        // hard_link is atomic and fails if the destination already exists.
        match fs::hard_link(&temp_path, &final_path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(StageError::AlreadyExists)
            }
            Err(error) => return Err(StageError::Io(error)),
        }
        // Once the final link exists, failures cannot be reported as a clean
        // retryable I/O error: the caller must inspect the published slot.
        if fs::remove_file(&temp_path).is_err() {
            return Err(StageError::CommitOutcomeUnknown);
        }
        if File::open(&root)
            .and_then(|directory| directory.sync_all())
            .is_err()
        {
            return Err(StageError::CommitOutcomeUnknown);
        }
        let mut published_intent = intent.clone();
        published_intent.artifact_path = final_path.to_string_lossy().into_owned();
        Ok(StagedArtifact {
            generation_id: intent.generation_id.clone(),
            artifact_sha256: digest,
            bytes: report.bytes,
            path: final_path.clone(),
            intent: published_intent,
        })
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generation::{PqcGenerationIntent, ML_DSA_65_PUBLIC_KEY_BYTES};
    use crate::update_transaction::{BootCandidate, UpdateTransaction, UpdateTrust};
    use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
    use sha2::Digest;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn signed_pqc_intent(
        path: &Path,
        id: &str,
        bytes: &[u8],
        seed: &[u8; 32],
    ) -> PqcGenerationIntent {
        let artifact_path = path.join(format!("{id}.efi"));
        fs::write(&artifact_path, bytes).unwrap();
        let mut intent = PqcGenerationIntent {
            version: 2,
            signature_algorithm: "ml-dsa-65-v1".into(),
            signer_key_id: String::new(),
            generation_id: id.into(),
            rollback_index: 1,
            artifact_path: artifact_path.to_string_lossy().into_owned(),
            artifact_sha256: format!("{:x}", Sha256::digest(bytes)),
            signature_hex: String::new(),
        };
        intent.sign_with_seed(seed).unwrap();
        intent
    }

    #[test]
    fn ml_dsa_slot_staging_reverifies_copy_and_feeds_update_trial_selection() {
        let id = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!("ozma-pqc-slot-stage-{id}"));
        let slots = base.join("slots");
        fs::create_dir_all(&slots).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&slots, fs::Permissions::from_mode(0o700)).unwrap();

        let seed = [0x61; 32];
        let signing_key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed).unwrap();
        assert_eq!(
            signing_key.public_key().as_ref().len(),
            ML_DSA_65_PUBLIC_KEY_BYTES
        );
        let signer = GenerationTrustKey::MlDsa65(signing_key.public_key().as_ref().to_vec());
        let outcome_seed = [0x62; 32];
        let outcome_key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &outcome_seed).unwrap();

        let candidate = signed_pqc_intent(&base, "pqc-candidate", b"candidate EFI", &seed);
        let source = PathBuf::from(&candidate.artifact_path);
        let candidate_envelope: GenerationEnvelope = candidate.clone().into();
        let staged =
            stage_signed_generation_envelope(&candidate_envelope, &source, &slots, &signer)
                .unwrap();
        assert_eq!(fs::read(&staged.path).unwrap(), b"candidate EFI");
        assert_eq!(staged.intent.artifact_path, staged.path.to_string_lossy());
        assert!(signer.verify(&staged.intent).unwrap().valid);

        let active = signed_pqc_intent(&base, "pqc-active", b"active EFI", &seed);
        let recovery = signed_pqc_intent(&base, "pqc-recovery", b"recovery EFI", &seed);
        let transaction_path = base.join("updates.json");
        let mut transaction = UpdateTransaction::initialize_with_trust(
            &transaction_path,
            unsafe { libc::geteuid() },
            UpdateTrust::with_outcome_signer(
                signer.clone(),
                crate::update_transaction::TrialOutcomeTrustKey::MlDsa65(
                    outcome_key.public_key().as_ref().to_vec(),
                ),
            ),
            active,
            recovery,
        )
        .unwrap();
        transaction.begin_trial(staged.intent).unwrap();
        assert_eq!(transaction.trial_generation(), Some("pqc-candidate"));
        let trial = transaction
            .development_candidate_descriptors()
            .unwrap()
            .into_iter()
            .find_map(|(candidate, envelope)| match candidate {
                BootCandidate::Trial { .. } => Some(envelope),
                _ => None,
            })
            .unwrap();
        assert_eq!(trial.generation_id, "pqc-candidate");
        assert!(signer.verify(&trial).unwrap().valid);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn stale_temporary_name_collision_uses_a_fresh_file() {
        let id = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!("ozma-slot-stage-stale-{id}"));
        let slots = base.join("slots");
        fs::create_dir_all(&slots).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&slots, fs::Permissions::from_mode(0o700)).unwrap();
        let stale = slots.join(".stage-123-0.tmp");
        fs::write(&stale, b"interrupted prior stage").unwrap();

        let sequence = AtomicU64::new(0);
        let (file, fresh) = create_stage_temp(&slots, 123, &sequence).unwrap();
        drop(file);

        assert_eq!(fresh, slots.join(".stage-123-1.tmp"));
        assert_eq!(fs::read(stale).unwrap(), b"interrupted prior stage");
        assert_eq!(
            fs::metadata(fresh).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_dir_all(base).unwrap();
    }
}
