//! Development-only bridge from the signed update journal to systemd-boot.
//!
//! The selector re-verifies the journal's signed artifacts and confines their
//! paths to a mounted ESP before writing a `loader.conf` default. A counted
//! trial entry lets systemd-boot fall back after its filename counter is
//! exhausted. This is not a boot verifier: firmware/bootloader trust,
//! anti-rollback, health approval, and recovery policy remain external.

use crate::update_transaction::{BootCandidate, UpdateError, UpdateTransaction};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub enum SelectorError {
    Update(UpdateError),
    Io(io::Error),
    UnsafeEsp,
    ArtifactOutsideEsp,
    BootEntryMissing,
    BootEntryDigestMismatch,
    InvalidEntryName,
    TrialEntryMustBeCounted,
    ActiveFallbackMissing,
}

impl std::fmt::Display for SelectorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Update(error) => write!(f, "update candidate rejected: {error}"),
            Self::Io(error) => write!(f, "development selector I/O failed: {error}"),
            Self::UnsafeEsp => write!(f, "ESP root or loader path is unsafe"),
            Self::ArtifactOutsideEsp => write!(f, "signed boot artifact is outside the ESP"),
            Self::BootEntryMissing => {
                write!(f, "derived systemd-boot entry is absent from the ESP")
            }
            Self::BootEntryDigestMismatch => {
                write!(f, "systemd-boot entry differs from signed artifact")
            }
            Self::InvalidEntryName => {
                write!(f, "signed boot artifact has an invalid EFI entry name")
            }
            Self::TrialEntryMustBeCounted => write!(
                f,
                "trial EFI entry must use systemd-boot's +TRIES-DONE name"
            ),
            Self::ActiveFallbackMissing => {
                write!(f, "active fallback artifact is absent from the ESP")
            }
        }
    }
}

impl std::error::Error for SelectorError {}

impl From<UpdateError> for SelectorError {
    fn from(value: UpdateError) -> Self {
        Self::Update(value)
    }
}

impl From<io::Error> for SelectorError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Resolve and render the highest-priority signed candidate as a systemd-boot
/// default. Signed artifacts live under `EFI/Ozma/slots`; boot entries are
/// separate files under `EFI/Linux`. This keeps the journal's signed artifact
/// path stable when systemd-boot renames a counted trial entry.
///
/// Development trials receive one boot attempt (`+1-0`). The boot entry bytes
/// must match the stable signed artifact exactly.
pub fn render_loader_conf(
    transaction: &UpdateTransaction,
    esp_root: impl AsRef<Path>,
) -> Result<String, SelectorError> {
    let esp_root = canonical_esp_root(esp_root.as_ref())?;
    let candidates = transaction.development_candidate_descriptors()?;
    let mut resolved = Vec::with_capacity(candidates.len());
    let slots_dir = canonical_child_dir(&esp_root, "EFI/Ozma/slots")?;
    let linux_dir = canonical_child_dir(&esp_root, "EFI/Linux")?;
    for (candidate, intent) in candidates {
        let artifact_path = Path::new(&intent.artifact_path);
        if artifact_path.parent() != Some(slots_dir.as_path()) {
            return Err(SelectorError::ArtifactOutsideEsp);
        }
        let metadata = fs::symlink_metadata(artifact_path)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(SelectorError::ArtifactOutsideEsp);
        }
        let canonical_artifact = fs::canonicalize(artifact_path)?;
        if !canonical_artifact.starts_with(&slots_dir) {
            return Err(SelectorError::ArtifactOutsideEsp);
        }
        let stable_name = artifact_path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| valid_entry_name(name))
            .ok_or(SelectorError::InvalidEntryName)?;
        if counted_entry(stable_name) || stable_name.contains('+') {
            return Err(SelectorError::InvalidEntryName);
        }
        let entry = match candidate {
            BootCandidate::Trial { .. } => {
                let stem = stable_name
                    .strip_suffix(".efi")
                    .ok_or(SelectorError::InvalidEntryName)?;
                format!("{stem}+1-0.efi")
            }
            BootCandidate::Active { .. } | BootCandidate::Recovery { .. } => stable_name.to_owned(),
        };
        if !valid_entry_name(&entry) {
            return Err(SelectorError::InvalidEntryName);
        }
        let boot_path = linux_dir.join(&entry);
        let boot_metadata =
            fs::symlink_metadata(&boot_path).map_err(|_| SelectorError::BootEntryMissing)?;
        if boot_metadata.file_type().is_symlink() || !boot_metadata.is_file() {
            return Err(SelectorError::BootEntryMissing);
        }
        let canonical_boot = fs::canonicalize(&boot_path)?;
        if !canonical_boot.starts_with(&linux_dir) {
            return Err(SelectorError::ArtifactOutsideEsp);
        }
        let boot_digest = format!("{:x}", Sha256::digest(fs::read(&canonical_boot)?));
        if !boot_digest.eq_ignore_ascii_case(&intent.artifact_sha256) {
            return Err(SelectorError::BootEntryDigestMismatch);
        }
        resolved.push((candidate, entry));
    }

    let Some((selected, selected_entry)) = resolved.first() else {
        return Err(SelectorError::ActiveFallbackMissing);
    };
    match selected {
        BootCandidate::Trial { .. } if !counted_entry(selected_entry) => {
            return Err(SelectorError::TrialEntryMustBeCounted)
        }
        BootCandidate::Active { .. } if counted_entry(selected_entry) => {
            return Err(SelectorError::InvalidEntryName)
        }
        _ => {}
    }

    if matches!(selected, BootCandidate::Trial { .. }) {
        let active_fallback = resolved
            .iter()
            .find_map(|(candidate, entry)| {
                matches!(candidate, BootCandidate::Active { .. }).then_some(entry)
            })
            .ok_or(SelectorError::ActiveFallbackMissing)?;
        if counted_entry(active_fallback) {
            return Err(SelectorError::InvalidEntryName);
        }
    }

    Ok(format!(
        "default {selected_entry}\ntimeout 0\nconsole-mode keep\n"
    ))
}

/// Atomically replace `loader/loader.conf` beneath an already mounted ESP and
/// flush the containing filesystem before returning on Linux. The ESP and its
/// parent directories must be owned by the calling UID.
pub fn write_loader_conf(
    transaction: &UpdateTransaction,
    esp_root: impl AsRef<Path>,
) -> Result<PathBuf, SelectorError> {
    let esp_root = canonical_esp_root(esp_root.as_ref())?;
    let contents = render_loader_conf(transaction, &esp_root)?;
    let loader_dir = esp_root.join("loader");
    let metadata = fs::symlink_metadata(&loader_dir)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(SelectorError::UnsafeEsp);
    }
    let target = loader_dir.join("loader.conf");
    if let Ok(metadata) = fs::symlink_metadata(&target) {
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(SelectorError::UnsafeEsp);
        }
    }
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temporary = loader_dir.join(format!(
        ".loader.conf.{}.{sequence}.tmp",
        std::process::id()
    ));
    let mut options = OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let result = (|| {
        let mut file = options.open(&temporary)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temporary, &target)?;
        let directory = File::open(&loader_dir)?;
        directory.sync_all()?;
        #[cfg(target_os = "linux")]
        if unsafe { libc::syncfs(directory.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok::<(), io::Error>(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result?;
    Ok(target)
}

fn canonical_esp_root(root: &Path) -> Result<PathBuf, SelectorError> {
    let metadata = fs::symlink_metadata(root)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(SelectorError::UnsafeEsp);
    }
    Ok(fs::canonicalize(root)?)
}

fn canonical_child_dir(root: &Path, relative: &str) -> Result<PathBuf, SelectorError> {
    let mut path = root.to_path_buf();
    for component in Path::new(relative).components() {
        let std::path::Component::Normal(name) = component else {
            return Err(SelectorError::UnsafeEsp);
        };
        path.push(name);
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(SelectorError::UnsafeEsp);
        }
    }
    let canonical = fs::canonicalize(path)?;
    if !canonical.starts_with(root) {
        return Err(SelectorError::ArtifactOutsideEsp);
    }
    Ok(canonical)
}

fn valid_entry_name(name: &str) -> bool {
    name.len() <= 255
        && name.ends_with(".efi")
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte))
        && !name.starts_with('.')
}

fn counted_entry(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".efi") else {
        return false;
    };
    let Some((_, counters)) = stem.rsplit_once('+') else {
        return false;
    };
    let Some((tries, done)) = counters.split_once('-') else {
        return false;
    };
    !tries.is_empty()
        && !done.is_empty()
        && tries.bytes().all(|byte| byte.is_ascii_digit())
        && done.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generation::GenerationIntent;
    use crate::update_transaction::{TrialOutcomeAttestation, TrialOutcomeDecision};
    use ed25519_dalek::SigningKey;
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;

    fn fixture(label: &str) -> (PathBuf, UpdateTransaction, SigningKey) {
        let root = std::env::temp_dir().join(format!(
            "ozma-development-selector-{label}-{}-{}",
            unsafe { libc::geteuid() },
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("EFI/Linux")).unwrap();
        fs::create_dir_all(root.join("EFI/Ozma/slots")).unwrap();
        fs::create_dir_all(root.join("loader")).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(root.join("EFI"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(root.join("EFI/Linux"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(root.join("EFI/Ozma"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(
            root.join("EFI/Ozma/slots"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        fs::set_permissions(root.join("loader"), fs::Permissions::from_mode(0o700)).unwrap();
        let key = SigningKey::from_bytes(&[19; 32]);
        let active = signed_intent(&root, "ozma-A.efi", "ozma-A.efi", "active-a", &key);
        let recovery = signed_intent(
            &root,
            "ozma-recovery.efi",
            "ozma-recovery.efi",
            "recovery-r",
            &key,
        );
        let transaction = UpdateTransaction::initialize(
            root.join("update-journal.json"),
            unsafe { libc::geteuid() },
            key.verifying_key().to_bytes(),
            active,
            recovery,
        )
        .unwrap();
        (root, transaction, key)
    }

    fn signed_intent(
        root: &Path,
        file: &str,
        boot_entry: &str,
        id: &str,
        key: &SigningKey,
    ) -> GenerationIntent {
        let path = root.join("EFI/Ozma/slots").join(file);
        let bytes = format!("signed UKI fixture {id}").into_bytes();
        fs::write(&path, &bytes).unwrap();
        fs::write(root.join("EFI/Linux").join(boot_entry), &bytes).unwrap();
        let mut intent = GenerationIntent {
            version: 1,
            generation_id: id.into(),
            artifact_path: path.display().to_string(),
            artifact_sha256: format!("{:x}", Sha256::digest(&bytes)),
            signature_hex: String::new(),
        };
        intent.sign_with_key(key).unwrap();
        intent
    }

    #[test]
    fn selects_signed_counted_trial_then_active_after_rollback_and_reopen() {
        let (root, mut transaction, key) = fixture("trial-fallback");
        let trial = signed_intent(&root, "ozma-B.efi", "ozma-B+1-0.efi", "trial-b", &key);
        transaction.begin_trial(trial).unwrap();
        assert_eq!(
            render_loader_conf(&transaction, &root).unwrap(),
            "default ozma-B+1-0.efi\ntimeout 0\nconsole-mode keep\n"
        );

        transaction.rollback_trial(true).unwrap();
        drop(transaction);
        let recovered = UpdateTransaction::open(
            root.join("update-journal.json"),
            unsafe { libc::geteuid() },
            key.verifying_key().to_bytes(),
        )
        .unwrap();
        assert_eq!(
            render_loader_conf(&recovered, &root).unwrap(),
            "default ozma-A.efi\ntimeout 0\nconsole-mode keep\n"
        );
        let target = write_loader_conf(&recovered, &root).unwrap();
        assert_eq!(
            fs::read_to_string(target).unwrap(),
            render_loader_conf(&recovered, &root).unwrap()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_tampered_trial_artifact_before_selector_update() {
        let (root, mut transaction, key) = fixture("tampered-trial");
        let trial = signed_intent(&root, "ozma-B.efi", "ozma-B+1-0.efi", "trial-b", &key);
        let trial_path = PathBuf::from(&trial.artifact_path);
        transaction.begin_trial(trial).unwrap();
        fs::write(&trial_path, b"tampered UKI").unwrap();
        assert!(matches!(
            render_loader_conf(&transaction, &root),
            Err(SelectorError::Update(UpdateError::InvalidIntent(_)))
        ));
        assert!(!root.join("loader/loader.conf").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn stable_trial_descriptor_survives_counted_boot_entry_rename() {
        let (root, mut transaction, key) = fixture("stable-trial-path");
        let trial = signed_intent(&root, "ozma-B.efi", "ozma-B+1-0.efi", "trial-b", &key);
        let stable_path = PathBuf::from(&trial.artifact_path);
        let trial_digest = trial.artifact_sha256.clone();
        transaction.begin_trial(trial).unwrap();
        let counted = root.join("EFI/Linux/ozma-B+1-0.efi");
        fs::rename(&counted, root.join("EFI/Linux/ozma-B+0-1.efi")).unwrap();
        let mut outcome = TrialOutcomeAttestation {
            version: 1,
            based_on_revision: transaction.revision(),
            generation_id: "trial-b".into(),
            artifact_sha256: trial_digest,
            boot_attempt_id: "qemu-attempt-1".into(),
            decision: TrialOutcomeDecision::HealthApproved,
            signature_hex: String::new(),
        };
        outcome.sign_with_key(&key).unwrap();
        transaction.apply_trial_outcome(outcome).unwrap();
        assert_eq!(transaction.active_generation(), "trial-b");
        assert!(transaction.trial_generation().is_none());
        assert!(stable_path.exists());

        drop(transaction);
        let recovered = UpdateTransaction::open(
            root.join("update-journal.json"),
            unsafe { libc::geteuid() },
            key.verifying_key().to_bytes(),
        )
        .unwrap();
        assert_eq!(recovered.active_generation(), "trial-b");
        assert_eq!(
            recovered.last_trial_outcome().unwrap().boot_attempt_id,
            "qemu-attempt-1"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_boot_entry_that_differs_from_stable_signed_artifact() {
        let (root, mut transaction, key) = fixture("boot-alias-tamper");
        let trial = signed_intent(&root, "ozma-B.efi", "ozma-B+1-0.efi", "trial-b", &key);
        transaction.begin_trial(trial).unwrap();
        fs::write(root.join("EFI/Linux/ozma-B+1-0.efi"), b"different UKI").unwrap();
        assert!(matches!(
            render_loader_conf(&transaction, &root),
            Err(SelectorError::BootEntryDigestMismatch)
        ));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_signed_artifact_outside_esp() {
        let (root, transaction, key) = fixture("outside-esp");
        let external_root = root.parent().unwrap().join(format!(
            "ozma-selector-outside-{}-{}",
            unsafe { libc::geteuid() },
            std::process::id()
        ));
        fs::create_dir_all(external_root.join("EFI/Linux")).unwrap();
        fs::create_dir_all(external_root.join("EFI/Ozma/slots")).unwrap();
        let intent = signed_intent(
            &external_root,
            "outside.efi",
            "outside.efi",
            "external",
            &key,
        );
        let mut with_trial = transaction;
        with_trial.begin_trial(intent).unwrap();
        assert!(matches!(
            render_loader_conf(&with_trial, &root),
            Err(SelectorError::ArtifactOutsideEsp)
        ));
        fs::remove_dir_all(external_root).unwrap();
        fs::remove_dir_all(root).unwrap();
    }
}
