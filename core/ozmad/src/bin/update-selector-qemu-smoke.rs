//! Development-only integration of signed update metadata with systemd-boot.
//! The embedded signing key is test material and must never authorize a build.
#[cfg(not(feature = "qemu-smoke"))]
compile_error!("update-selector-qemu-smoke requires the qemu-smoke feature");

use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use ed25519_dalek::SigningKey;
use ozmad::{
    development_selector::{
        render_loader_entry_oneshot, write_loader_conf, write_loader_entry_oneshot,
    },
    generation::{GenerationEnvelope, GenerationIntent, GenerationTrustKey, PqcGenerationIntent},
    generation_trust_policy::{generation_key_id, GenerationAlgorithm},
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
    if use_ml_dsa {
        args.remove(0);
    }
    if args.first().is_some_and(|arg| arg == "write-root-policy") {
        args.remove(0);
        if args.len() != 1 {
            return Err(
                "usage: update-selector-qemu-smoke [--ml-dsa-65] write-root-policy POLICY_PATH"
                    .into(),
            );
        }
        return write_test_root_policy(Path::new(&args[0]), use_ml_dsa);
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
        return record_synthetic_rejection(
            Path::new(&args[1]),
            &args[2].to_string_lossy(),
            use_ml_dsa,
        );
    }
    if args.len() != 2 {
        return Err("usage: update-selector-qemu-smoke [--ml-dsa-65] ESP_ROOT JOURNAL_PATH".into());
    }
    let esp = Path::new(&args[0]);
    let journal = &args[1];
    if use_ml_dsa {
        return initialize_ml_dsa_trial(
            esp,
            Path::new(&args[1]),
            root_policy.as_deref().map(Path::new),
        );
    }
    println!("update-selector-algorithm=ed25519-v1");
    let key = SigningKey::from_bytes(&[0x5a; 32]);
    let active = signed_intent(esp, "ozma-A.efi", "active-A", &key)?;
    let recovery = signed_intent(esp, "ozma-A.efi", "recovery-A", &key)?;
    let trial = signed_intent(esp, "ozma-B.efi", "trial-B", &key)?;
    let owner = unsafe { libc::geteuid() };
    let mut transaction = UpdateTransaction::initialize(
        journal,
        owner,
        key.verifying_key().to_bytes(),
        active,
        recovery,
    )?;
    transaction.begin_trial(trial)?;
    let config = write_loader_conf(&transaction, esp)?;
    let one_shot = render_loader_entry_oneshot(&transaction)?
        .ok_or("pending trial did not produce a one-shot boot entry")?;
    let efivars_dir = Path::new("/sys/firmware/efi/efivars");
    write_loader_entry_oneshot(&transaction, efivars_dir)?
        .ok_or("pending trial did not write a one-shot boot entry")?;
    println!(
        "update-selector-trial=selected journal-revision={} entry=ozma-b+1-0.efi",
        transaction.revision()
    );
    println!("update-selector-oneshot=selected entry={one_shot}");
    println!("update-selector-loader-conf={}", config.display());
    Ok(())
}

fn write_test_root_policy(path: &Path, use_ml_dsa: bool) -> Result<(), Box<dyn std::error::Error>> {
    let (algorithm, public_key) = if use_ml_dsa {
        let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[0x5a; 32])?;
        (
            GenerationAlgorithm::MlDsa65V1,
            key.public_key().as_ref().to_vec(),
        )
    } else {
        let key = SigningKey::from_bytes(&[0x5a; 32]);
        (
            GenerationAlgorithm::Ed25519V1,
            key.verifying_key().to_bytes().to_vec(),
        )
    };
    let policy = serde_json::json!({
        "format": 1,
        "algorithm": algorithm.as_str(),
        "key_id": generation_key_id(&public_key),
        "public_key_hex": hex(&public_key),
    });
    fs::write(path, serde_json::to_vec(&policy)?)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    println!(
        "update-selector-test-generation-policy=written algorithm={} key-id={}",
        algorithm.as_str(),
        generation_key_id(&public_key)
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
    let config = write_loader_conf(&transaction, &esp)?;
    let one_shot = render_loader_entry_oneshot(&transaction)?
        .ok_or("pending trial did not produce a one-shot boot entry")?;
    write_loader_entry_oneshot(&transaction, Path::new("/sys/firmware/efi/efivars"))?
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
    use_ml_dsa: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // Explicit test-only key shared with the selector seed path. This does not
    // represent a production signing authority or trusted health appraisal.
    let owner = unsafe { libc::geteuid() };
    let key = SigningKey::from_bytes(&[0x5a; 32]);
    let generation_key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[0x5a; 32])?;
    let outcome_key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[0x6b; 32])?;
    let trust = if use_ml_dsa {
        UpdateTrust::with_outcome_signer(
            GenerationTrustKey::MlDsa65(generation_key.public_key().as_ref().to_vec()),
            TrialOutcomeTrustKey::MlDsa65(outcome_key.public_key().as_ref().to_vec()),
        )
    } else {
        UpdateTrust::ed25519(key.verifying_key().to_bytes())
    };
    if use_ml_dsa {
        println!(
            "update-selector-algorithm=ml-dsa-65-v1 generation-key-id={}",
            PqcGenerationIntent::signer_key_id(generation_key.public_key().as_ref())
        );
    } else {
        println!("update-selector-algorithm=ed25519-v1");
    }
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
    if use_ml_dsa {
        outcome.sign_with_ml_dsa_seed(&[0x6b; 32])?;
    } else {
        outcome.sign_with_key(&key)?;
    }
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
    if let Some(stored) = reopened.last_trial_outcome() {
        match (&stored.signature_algorithm, use_ml_dsa) {
            (Some(algorithm), true) if algorithm == "ml-dsa-65-v1" => {
                stored.verify_with_ml_dsa_key(outcome_key.public_key().as_ref())?
            }
            (None, false) => stored.verify_with_pinned_key(&key.verifying_key().to_bytes())?,
            _ => {
                return Err("reopened outcome algorithm differs from selected trust profile".into())
            }
        }
    }
    println!(
        "update-selector-trial-outcome=recorded decision=health_rejected generation={} journal-revision={revision} attempt={boot_attempt_id} trial-cleared=yes receipt-reopened=yes",
        trial.generation_id
    );
    Ok(())
}

fn signed_intent(
    esp: &Path,
    filename: &str,
    generation: &str,
    key: &SigningKey,
) -> Result<GenerationIntent, Box<dyn std::error::Error>> {
    let path = esp.join("EFI/Ozma/slots").join(filename);
    let bytes = fs::read(&path)?;
    let mut intent = GenerationIntent {
        version: 1,
        generation_id: generation.into(),
        artifact_path: path.display().to_string(),
        artifact_sha256: format!("{:x}", Sha256::digest(&bytes)),
        signature_hex: String::new(),
    };
    intent.sign_with_key(key)?;
    Ok(intent)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
