//! Development-only integration of signed update metadata with systemd-boot.
//! The embedded signing key is test material and must never authorize a build.
#[cfg(not(feature = "qemu-smoke"))]
compile_error!("update-selector-qemu-smoke requires the qemu-smoke feature");

use ed25519_dalek::SigningKey;
use ozmad::{
    development_selector::{
        render_loader_entry_oneshot, write_loader_conf, write_loader_entry_oneshot,
    },
    generation::GenerationIntent,
    update_transaction::{TrialOutcomeAttestation, TrialOutcomeDecision, UpdateTransaction},
};
use sha2::{Digest, Sha256};
use std::{env, fs, path::Path, process};

fn main() {
    if let Err(error) = run() {
        eprintln!("update-selector-smoke-error={error}");
        process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.first().is_some_and(|arg| arg == "reject") {
        if args.len() != 3 {
            return Err(
                "usage: update-selector-qemu-smoke reject JOURNAL_PATH BOOT_ATTEMPT_ID".into(),
            );
        }
        return record_synthetic_rejection(Path::new(&args[1]), &args[2].to_string_lossy());
    }
    if args.len() != 2 {
        return Err("usage: update-selector-qemu-smoke ESP_ROOT JOURNAL_PATH".into());
    }
    let esp = Path::new(&args[0]);
    let journal = &args[1];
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

fn record_synthetic_rejection(
    journal: &Path,
    boot_attempt_id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    // Explicit test-only key shared with the selector seed path. This does not
    // represent a production signing authority or trusted health appraisal.
    let key = SigningKey::from_bytes(&[0x5a; 32]);
    let owner = unsafe { libc::geteuid() };
    let mut transaction = UpdateTransaction::open(journal, owner, key.verifying_key().to_bytes())?;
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
    outcome.sign_with_key(&key)?;
    let revision = transaction.apply_trial_outcome(outcome)?;
    // The transaction owns the single-writer journal lock for its lifetime.
    // Release it before reopening to verify the committed rejection receipt.
    drop(transaction);
    let reopened = UpdateTransaction::open(journal, owner, key.verifying_key().to_bytes())?;
    let stored = reopened
        .last_trial_outcome()
        .ok_or("signed trial outcome was not persisted")?;
    if reopened.trial_generation().is_some()
        || stored.decision != TrialOutcomeDecision::HealthRejected
        || stored.boot_attempt_id != boot_attempt_id
    {
        return Err("persisted trial rejection did not match the synthetic decision".into());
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
