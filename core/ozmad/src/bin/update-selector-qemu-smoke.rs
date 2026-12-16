//! Development-only integration of signed update metadata with systemd-boot.
//! The embedded signing key is test material and must never authorize a build.
#[cfg(not(feature = "qemu-smoke"))]
compile_error!("update-selector-qemu-smoke requires the qemu-smoke feature");

use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use ozmad::{
    development_selector::{
        render_loader_entry_oneshot, write_loader_conf, write_loader_entry_oneshot,
    },
    generation::{GenerationEnvelope, GenerationTrustKey, PqcGenerationIntent},
    generation_trust_policy::{generation_key_id, GenerationAlgorithm},
    platform_update_authority::{
        BootMetadataSnapshot, PlatformUpdateError, ProtectedRollbackFloor, RollbackFloorAdvance,
        RollbackFloorState,
    },
    update_transaction::{
        TrialOutcomeAttestation, TrialOutcomeDecision, TrialOutcomeTrustKey, UpdateTransaction,
        UpdateTrust,
    },
};
use sha2::{Digest, Sha256};
use std::{env, fs, os::unix::fs::PermissionsExt, path::Path, process};

fn main() {
    if let Err(error) = run() {
        eprintln!("update-selector-smoke-error={error}");
        process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args: Vec<_> = env::args_os().skip(1).collect();
    let use_ml_dsa = args.first().is_some_and(|arg| arg == "--ml-dsa-65");
    if !use_ml_dsa {
        return Err("select the required --ml-dsa-65 profile".into());
    }
    args.remove(0);
    if args.first().is_some_and(|arg| arg == "write-root-policy") {
        args.remove(0);
        if args.len() != 1 {
            return Err(
                "usage: update-selector-qemu-smoke [--ml-dsa-65] write-root-policy POLICY_PATH"
                    .into(),
            );
        }
        return write_test_root_policy(Path::new(&args[0]));
    }
    let root_policy = if args
        .first()
        .is_some_and(|arg| arg == "--root-generation-policy")
    {
        args.remove(0);
        if args.is_empty() {
            return Err("--root-generation-policy requires a path".into());
        }
        Some(args.remove(0))
    } else {
        None
    };
    if args.first().is_some_and(|arg| arg == "reject") {
        if args.len() != 3 {
            return Err(
                "usage: update-selector-qemu-smoke [--ml-dsa-65] reject JOURNAL_PATH BOOT_ATTEMPT_ID".into(),
            );
        }
        return record_synthetic_rejection(Path::new(&args[1]), &args[2].to_string_lossy());
    }
    if args.len() != 2 {
        return Err("usage: update-selector-qemu-smoke [--ml-dsa-65] ESP_ROOT JOURNAL_PATH".into());
    }
    let esp = Path::new(&args[0]);
    initialize_ml_dsa_trial(
        esp,
        Path::new(&args[1]),
        root_policy.as_deref().map(Path::new),
    )
}

/// QEMU smoke fixture only. This in-memory value lets the selector exercise
/// signed candidate validation; it is not durable, protected, or a production
/// rollback authority. Production boot selection continues to fail closed
/// while no platform-backed adapter is available.
struct SimulatedQemuRollbackFloor(RollbackFloorState);

impl ProtectedRollbackFloor for SimulatedQemuRollbackFloor {
    fn read_floor(&mut self) -> Result<RollbackFloorState, PlatformUpdateError> {
        Ok(self.0.clone())
    }

    fn compare_and_advance(
        &mut self,
        _expected: &RollbackFloorState,
        _next: &RollbackFloorState,
        _expected_metadata: &BootMetadataSnapshot,
    ) -> Result<RollbackFloorAdvance, PlatformUpdateError> {
        Err(PlatformUpdateError::BackendRejected)
    }
}

fn write_test_root_policy(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[0x5a; 32])?;
    let public_key = key.public_key().as_ref();
    let policy = serde_json::json!({
        "format": 1,
        "algorithm": GenerationAlgorithm::MlDsa65V1.as_str(),
        "key_id": generation_key_id(public_key),
        "public_key_hex": hex(public_key),
    });
    fs::write(path, serde_json::to_vec(&policy)?)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    println!(
        "update-selector-test-generation-policy=written algorithm=ml-dsa-65-v1 key-id={}",
        generation_key_id(public_key)
    );
    Ok(())
}

fn initialize_ml_dsa_trial(
    esp: &Path,
    journal: &Path,
    root_policy: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    // Deterministic development-only keys. The generation and outcome domains
    // have distinct keys and the QEMU config opts into this profile explicitly.
    const GENERATION_SEED: [u8; 32] = [0x5a; 32];
    const OUTCOME_SEED: [u8; 32] = [0x6b; 32];
    let generation_key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &GENERATION_SEED)?;
    let outcome_key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &OUTCOME_SEED)?;
    let active = signed_ml_dsa_intent(esp, "ozma-A.efi", "active-A", &GENERATION_SEED)?;
    let recovery = signed_ml_dsa_intent(esp, "ozma-A.efi", "recovery-A", &GENERATION_SEED)?;
    let trial = signed_ml_dsa_intent(esp, "ozma-B.efi", "trial-B", &GENERATION_SEED)?;
    let trust = UpdateTrust::with_outcome_signer(
        GenerationTrustKey::MlDsa65(generation_key.public_key().as_ref().to_vec()),
        TrialOutcomeTrustKey::MlDsa65(outcome_key.public_key().as_ref().to_vec()),
    );
    let owner = unsafe { libc::geteuid() };
    let mut transaction = if let Some(policy_path) = root_policy {
        UpdateTransaction::initialize_with_root_generation_policy(
            journal,
            owner,
            policy_path,
            TrialOutcomeTrustKey::MlDsa65(outcome_key.public_key().as_ref().to_vec()),
            active,
            recovery,
        )?
    } else {
        UpdateTransaction::initialize_with_trust(journal, owner, trust, active, recovery)?
    };
    transaction.begin_trial(trial)?;
    let esp = esp.to_path_buf();
    // This smoke executable is feature-gated and development-only. The
    // in-memory fixture tests selection mechanics without claiming platform
    // rollback enforcement; production retains its unavailable adapter.
    let active = transaction.active_intent();
    let mut floor = SimulatedQemuRollbackFloor(RollbackFloorState {
        rollback_index: active.rollback_index,
        generation_id: active.generation_id.clone(),
        artifact_sha256: active.artifact_sha256.clone(),
    });
    println!("update-selector-rollback-floor=simulated-qemu-only");
    let config = write_loader_conf(&transaction, &esp, &mut floor)?;
    let one_shot = render_loader_entry_oneshot(&transaction, &mut floor)?
        .ok_or("pending trial did not produce a one-shot boot entry")?;
    write_loader_entry_oneshot(
        &transaction,
        Path::new("/sys/firmware/efi/efivars"),
        &mut floor,
    )?
    .ok_or("pending trial did not write a one-shot boot entry")?;
    println!(
        "update-selector-algorithm=ml-dsa-65-v1 generation-key-id={}",
        PqcGenerationIntent::signer_key_id(generation_key.public_key().as_ref())
    );
    println!(
        "update-selector-trial=selected journal-revision={} entry=ozma-b+1-0.efi",
        transaction.revision()
    );
    println!("update-selector-oneshot=selected entry={one_shot}");
    println!("update-selector-loader-conf={}", config.display());
    Ok(())
}

fn signed_ml_dsa_intent(
    esp: &Path,
    filename: &str,
    generation: &str,
    seed: &[u8; 32],
) -> Result<GenerationEnvelope, Box<dyn std::error::Error>> {
    let path = esp.join("EFI/Ozma/slots").join(filename);
    let bytes = fs::read(&path)?;
    let mut intent = PqcGenerationIntent {
        version: 2,
        signature_algorithm: "ml-dsa-65-v1".into(),
        signer_key_id: String::new(),
        generation_id: generation.into(),
        // The floor binds index 1 to the active identity. Give the synthetic
        // recovery entry a newer index so it remains selectable without
        // claiming an alternate image at the protected floor identity.
        rollback_index: if generation == "active-A" { 1 } else { 2 },
        artifact_path: path.display().to_string(),
        artifact_sha256: format!("{:x}", Sha256::digest(&bytes)),
        signature_hex: String::new(),
    };
    intent.sign_with_seed(seed)?;
    Ok(intent.into())
}

fn record_synthetic_rejection(
    journal: &Path,
    boot_attempt_id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    // Explicit test-only key shared with the selector seed path. This does not
    // represent a production signing authority or trusted health appraisal.
    let owner = unsafe { libc::geteuid() };
    let generation_key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[0x5a; 32])?;
    let outcome_key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[0x6b; 32])?;
    let trust = UpdateTrust::with_outcome_signer(
        GenerationTrustKey::MlDsa65(generation_key.public_key().as_ref().to_vec()),
        TrialOutcomeTrustKey::MlDsa65(outcome_key.public_key().as_ref().to_vec()),
    );
    println!(
        "update-selector-algorithm=ml-dsa-65-v1 generation-key-id={}",
        PqcGenerationIntent::signer_key_id(generation_key.public_key().as_ref())
    );
    let mut transaction = UpdateTransaction::open_with_trust(journal, owner, trust.clone())?;
    let trial = transaction
        .development_candidate_descriptors()?
        .into_iter()
        .find_map(|(candidate, intent)| match candidate {
            ozmad::update_transaction::BootCandidate::Trial { .. } => Some(intent),
            _ => None,
        })
        .ok_or("no pending trial descriptor to reject")?;
    let mut outcome = TrialOutcomeAttestation {
        version: 1,
        signature_algorithm: None,
        signer_key_id: None,
        based_on_revision: transaction.revision(),
        generation_id: trial.generation_id.clone(),
        artifact_sha256: trial.artifact_sha256.clone(),
        boot_attempt_id: boot_attempt_id.to_owned(),
        decision: TrialOutcomeDecision::HealthRejected,
        signature_hex: String::new(),
    };
    outcome.sign_with_ml_dsa_seed(&[0x6b; 32])?;
    let revision = transaction.apply_trial_outcome(outcome)?;
    // The transaction owns the single-writer journal lock for its lifetime.
    // Release it before reopening to verify the committed rejection receipt.
    drop(transaction);
    let reopened = UpdateTransaction::open_with_trust(journal, owner, trust)?;
    let stored = reopened
        .last_trial_outcome()
        .ok_or("signed trial outcome was not persisted")?;
    if reopened.trial_generation().is_some()
        || stored.decision != TrialOutcomeDecision::HealthRejected
        || stored.boot_attempt_id != boot_attempt_id
    {
        return Err("persisted trial rejection did not match the synthetic decision".into());
    }
    let stored = reopened.last_trial_outcome().unwrap();
    if stored.signature_algorithm.as_deref() != Some("ml-dsa-65-v1") {
        return Err("reopened outcome algorithm differs from ML-DSA policy".into());
    }
    stored.verify_with_ml_dsa_key(outcome_key.public_key().as_ref())?;
    println!(
        "update-selector-trial-outcome=recorded decision=health_rejected generation={} journal-revision={revision} attempt={boot_attempt_id} trial-cleared=yes receipt-reopened=yes",
        trial.generation_id
    );
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
