//! QEMU-only bridge from the Supervisor to the development update journal.
//!
//! This path is compiled only with `qemu-smoke`. A root-owned fixture policy
//! requests a synthetic rejection after the counted B entry has fallen back
//! to A. The Supervisor applies the signed outcome to `UpdateTransaction`,
//! reopens the journal, and publishes a read-only report for the signed test
//! app. This is not health authority or a production update interface.

use crate::generation_trust_policy::{
    CoreGenerationTrustPolicy, CORE_GENERATION_TRUST_POLICY_PATH,
};
use crate::update_transaction::{
    BootCandidate, TrialOutcomeAttestation, TrialOutcomeDecision, TrialOutcomeTrustKey,
    UpdateTransaction, UpdateTrust,
};
use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const CONFIG_PATH: &str = "/etc/ozma/3b-update-transaction.json";
const MAX_CONFIG_BYTES: u64 = 8 * 1024;
const MAX_REPORT_BYTES: usize = 16 * 1024;
const TEST_OUTCOME_SEED: [u8; 32] = [0x6b; 32];
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    format: u32,
    /// Every enabled root policy must name its accepted generation profile.
    /// Missing values must not silently downgrade a future PQC policy.
    signature_algorithm: String,
    journal_path: PathBuf,
    report_path: PathBuf,
    expected_active_generation: String,
    expected_trial_generation: String,
    boot_attempt_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomeReport {
    pub report_version: u32,
    pub classification: String,
    pub qualification: String,
    pub journal_revision: u64,
    pub active_generation: String,
    pub active_artifact_sha256: String,
    pub trial_outcome: TrialOutcomeAttestation,
}

/// Called by `ozmad` at Supervisor startup. The initramfs sets the trigger
/// only when systemd-boot's counted B entry has been renamed to its exhausted
/// form and the fallback A UKI is running.
pub fn apply_fallback_outcome_from_root_policy() -> io::Result<Option<OutcomeReport>> {
    if std::env::var_os("OZMA_3B_FALLBACK_DETECTED").as_deref() != Some(std::ffi::OsStr::new("1")) {
        return Ok(None);
    }
    process_fallback(Path::new(CONFIG_PATH), 0).map(Some)
}

fn process_fallback(config_path: &Path, expected_owner_uid: u32) -> io::Result<OutcomeReport> {
    let config = read_config(config_path, expected_owner_uid)?;
    let ed25519_outcome_key = SigningKey::from_bytes(&TEST_OUTCOME_SEED);
    let outcome_key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &TEST_OUTCOME_SEED)
        .map_err(|_| invalid_data("invalid ML-DSA outcome test key"))?;
    let outcome_trust = match config.signature_algorithm.as_str() {
        "ed25519-v1" => {
            TrialOutcomeTrustKey::Ed25519(ed25519_outcome_key.verifying_key().to_bytes())
        }
        "ml-dsa-65-v1" => TrialOutcomeTrustKey::MlDsa65(outcome_key.public_key().as_ref().to_vec()),
        _ => return Err(invalid_data("unsupported update signature algorithm")),
    };
    let generation_policy = CoreGenerationTrustPolicy::load(
        Path::new(CORE_GENERATION_TRUST_POLICY_PATH),
        expected_owner_uid,
    )?;
    if generation_policy.algorithm().as_str() != config.signature_algorithm {
        return Err(invalid_data(
            "generation trust algorithm differs from update transaction policy",
        ));
    }
    let trust = UpdateTrust::from_core_generation_policy(&generation_policy, outcome_trust);
    let mut transaction =
        UpdateTransaction::open_with_trust(&config.journal_path, expected_owner_uid, trust.clone())
            .map_err(invalid_data)?;

    match transaction.trial_generation() {
        Some(generation) if generation == config.expected_trial_generation => {
            let trial = transaction
                .development_candidate_descriptors()
                .map_err(invalid_data)?
                .into_iter()
                .find_map(|(candidate, descriptor)| match candidate {
                    BootCandidate::Trial { .. } => Some(descriptor),
                    _ => None,
                })
                .ok_or_else(|| invalid_data("pending trial descriptor is absent"))?;
            let mut outcome = TrialOutcomeAttestation {
                version: 1,
                signature_algorithm: None,
                signer_key_id: None,
                based_on_revision: transaction.revision(),
                generation_id: trial.generation_id.clone(),
                artifact_sha256: trial.artifact_sha256.clone(),
                boot_attempt_id: config.boot_attempt_id.clone(),
                decision: TrialOutcomeDecision::HealthRejected,
                signature_hex: String::new(),
            };
            if config.signature_algorithm == "ml-dsa-65-v1" {
                outcome
                    .sign_with_ml_dsa_seed(&TEST_OUTCOME_SEED)
                    .map_err(invalid_data)?;
            } else {
                outcome
                    .sign_with_key(&ed25519_outcome_key)
                    .map_err(invalid_data)?;
            }
            transaction
                .apply_trial_outcome(outcome)
                .map_err(invalid_data)?;
        }
        Some(_) => return Err(invalid_data("pending trial differs from root policy")),
        None => {}
    }
    drop(transaction);

    // Reopen is the recovery boundary: only publish what the durable journal
    // actually retained, including the signed rejection receipt.
    let transaction =
        UpdateTransaction::open_with_trust(&config.journal_path, expected_owner_uid, trust)
            .map_err(invalid_data)?;
    if transaction.active_generation() != config.expected_active_generation
        || transaction.trial_generation().is_some()
    {
        return Err(invalid_data(
            "reopened update journal is not in the expected fallback state",
        ));
    }
    let outcome = transaction
        .last_trial_outcome()
        .cloned()
        .ok_or_else(|| invalid_data("reopened update journal has no trial outcome"))?;
    match config.signature_algorithm.as_str() {
        "ml-dsa-65-v1" => outcome
            .verify_with_ml_dsa_key(outcome_key.public_key().as_ref())
            .map_err(invalid_data)?,
        "ed25519-v1" => outcome
            .verify_with_pinned_key(&ed25519_outcome_key.verifying_key().to_bytes())
            .map_err(invalid_data)?,
        _ => return Err(invalid_data("unsupported update signature algorithm")),
    }
    if outcome.decision != TrialOutcomeDecision::HealthRejected
        || outcome.generation_id != config.expected_trial_generation
        || outcome.boot_attempt_id != config.boot_attempt_id
    {
        return Err(invalid_data(
            "reopened trial outcome differs from root policy",
        ));
    }
    let report = OutcomeReport {
        report_version: 1,
        classification: "development-only".into(),
        qualification: "none".into(),
        journal_revision: transaction.revision(),
        active_generation: transaction.active_generation().into(),
        active_artifact_sha256: transaction.active_intent().artifact_sha256.clone(),
        trial_outcome: outcome,
    };
    let bytes = serde_json::to_vec(&report).map_err(invalid_data)?;
    if bytes.len() > MAX_REPORT_BYTES {
        return Err(invalid_data("update outcome report exceeds size bound"));
    }
    publish_report(&config.report_path, expected_owner_uid, &bytes)?;
    println!(
        "ozmad-update-transaction-fallback=applied-and-reopened active={} active-sha256={} rejected-trial={} trial-sha256={} attempt={} journal-revision={} report={}",
        report.active_generation,
        report.active_artifact_sha256,
        report.trial_outcome.generation_id,
        report.trial_outcome.artifact_sha256,
        report.trial_outcome.boot_attempt_id,
        report.journal_revision,
        config.report_path.display(),
    );
    Ok(report)
}

fn read_config(path: &Path, expected_owner_uid: u32) -> io::Result<Config> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "config has no parent"))?;
    let parent_meta = fs::symlink_metadata(parent)?;
    if !parent_meta.is_dir()
        || parent_meta.file_type().is_symlink()
        || parent_meta.uid() != expected_owner_uid
        || parent_meta.mode() & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "update transaction config parent is not trusted",
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != expected_owner_uid
        || meta.mode() & 0o777 != 0o600
        || meta.nlink() != 1
        || meta.len() > MAX_CONFIG_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "update transaction config must be root-owned mode 0600 and bounded",
        ));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(invalid_data("update transaction config exceeds size bound"));
    }
    let config: Config = serde_json::from_slice(&bytes).map_err(invalid_data)?;
    if config.format != 2
        || !matches!(
            config.signature_algorithm.as_str(),
            "ed25519-v1" | "ml-dsa-65-v1"
        )
        || config.journal_path.as_os_str().is_empty()
        || config.report_path.as_os_str().is_empty()
        || config.expected_active_generation.is_empty()
        || config.expected_trial_generation.is_empty()
        || config.boot_attempt_id.is_empty()
        || config.boot_attempt_id.len() > 128
    {
        return Err(invalid_data("invalid update transaction config values"));
    }
    Ok(config)
}

fn publish_report(path: &Path, owner_uid: u32, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "report has no parent"))?;
    fs::create_dir_all(parent)?;
    let parent_meta = fs::symlink_metadata(parent)?;
    if !parent_meta.is_dir()
        || parent_meta.file_type().is_symlink()
        || parent_meta.uid() != owner_uid
        || parent_meta.mode() & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "update outcome report parent is not trusted",
        ));
    }
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "report has no name"))?
        .to_string_lossy();
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temporary = parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), sequence));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&temporary)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        file.set_permissions(fs::Permissions::from_mode(0o444))?;
        fs::rename(&temporary, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn invalid_data(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn write_policy(contents: &str) -> (PathBuf, PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "ozma-update-policy-{}-{}",
            unsafe { libc::geteuid() },
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("policy.json");
        fs::write(&path, contents).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        (root, path)
    }

    #[test]
    fn root_policy_requires_explicit_supported_algorithm_profile() {
        let owner_uid = unsafe { libc::geteuid() };
        for contents in [
            r#"{"format":2,"journal_path":"journal","report_path":"report","expected_active_generation":"a","expected_trial_generation":"b","boot_attempt_id":"attempt"}"#,
            r#"{"format":2,"signature_algorithm":"future-v1","journal_path":"journal","report_path":"report","expected_active_generation":"a","expected_trial_generation":"b","boot_attempt_id":"attempt"}"#,
            r#"{"format":1,"signature_algorithm":"ed25519-v1","journal_path":"journal","report_path":"report","expected_active_generation":"a","expected_trial_generation":"b","boot_attempt_id":"attempt"}"#,
        ] {
            let (root, path) = write_policy(contents);
            assert!(read_config(&path, owner_uid).is_err());
            fs::remove_dir_all(root).unwrap();
        }

        let (root, path) = write_policy(
            r#"{"format":2,"signature_algorithm":"ml-dsa-65-v1","journal_path":"journal","report_path":"report","expected_active_generation":"a","expected_trial_generation":"b","boot_attempt_id":"attempt"}"#,
        );
        assert_eq!(
            read_config(&path, owner_uid).unwrap().signature_algorithm,
            "ml-dsa-65-v1"
        );
        fs::remove_dir_all(root).unwrap();
    }
}
