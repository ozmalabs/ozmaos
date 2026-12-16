//! Development-only bridge from the signed update journal to systemd-boot.
//!
//! The selector re-verifies the journal's signed artifacts and confines their
//! paths to a mounted ESP before writing a persistent `loader.conf` default
//! and a one-shot systemd-boot trial selection. This is not a boot verifier:
//! firmware/bootloader trust, health approval, recovery policy, and production
//! platform qualification remain external. Each selector operation requires a
//! platform floor read and rejects signed candidates below that floor. ESP
//! writes are not atomic with floor updates; production selection must use the
//! platform metadata transaction authority.

use crate::platform_update_authority::{
    GenerationReference, PlatformUpdateError, ProtectedRollbackFloor,
};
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
    UnsafeEfivars,
    ArtifactOutsideEsp,
    BootEntryMissing,
    BootEntryDigestMismatch,
    InvalidEntryName,
    TrialEntryMustBeCounted,
    ActiveFallbackMissing,
    Platform(PlatformUpdateError),
}

impl std::fmt::Display for SelectorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Update(error) => write!(f, "update candidate rejected: {error}"),
            Self::Io(error) => write!(f, "development selector I/O failed: {error}"),
            Self::UnsafeEsp => write!(f, "ESP root or loader path is unsafe"),
            Self::UnsafeEfivars => write!(f, "EFI variable directory or target is unsafe"),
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
            Self::Platform(error) => write!(f, "platform rollback-floor check failed: {error}"),
        }
    }
}

impl std::error::Error for SelectorError {}

impl From<UpdateError> for SelectorError {
    fn from(value: UpdateError) -> Self {
        Self::Update(value)
    }
}

impl From<PlatformUpdateError> for SelectorError {
    fn from(value: PlatformUpdateError) -> Self {
        Self::Platform(value)
    }
}

impl From<io::Error> for SelectorError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

fn verify_candidate_floor(
    transaction: &UpdateTransaction,
    floor_authority: &mut impl ProtectedRollbackFloor,
) -> Result<(), SelectorError> {
    let floor = floor_authority.read_floor()?;
    for (_, intent) in transaction.development_candidate_descriptors()? {
        let reference = GenerationReference {
            rollback_index: intent.rollback_index,
            generation_id: intent.generation_id.clone(),
            artifact_sha256: intent.artifact_sha256.clone(),
            // The development selector's boot-entry ID is derived later from
            // the signed artifact path. This identity token is only used by
            // the shared generation/floor validator here.
            boot_entry_id: intent.generation_id.clone(),
        };
        reference.validate_against_floor(&floor)?;
    }
    Ok(())
}

/// Render the persistent systemd-boot default from the signed transaction.
/// A pending trial keeps its active fallback as default; use
/// `render_loader_entry_oneshot` for the one-attempt trial selection. Signed
/// artifacts live under `EFI/Ozma/slots`; boot entries are separate files
/// under `EFI/Linux`.
///
/// Development trials receive one boot attempt (`+1-0`). The counted filename
/// is lowercase; a separate one-shot glob accounts for systemd-boot versions
/// that retain or strip the count suffix from entry IDs. Boot entry bytes must
/// match the stable signed artifact exactly.
pub fn render_loader_conf(
    transaction: &UpdateTransaction,
    esp_root: impl AsRef<Path>,
    floor_authority: &mut impl ProtectedRollbackFloor,
) -> Result<String, SelectorError> {
    verify_candidate_floor(transaction, floor_authority)?;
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
        let stable_id = stable_name.to_ascii_lowercase();
        let (entry, selector_id) = match candidate {
            BootCandidate::Trial { .. } => {
                let stem = stable_id
                    .strip_suffix(".efi")
                    .ok_or(SelectorError::InvalidEntryName)?;
                (format!("{stem}+1-0.efi"), format!("{stem}*.efi"))
            }
            BootCandidate::Active { .. } | BootCandidate::Recovery { .. } => {
                (stable_name.to_owned(), stable_id)
            }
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
        resolved.push((candidate, entry, selector_id));
    }

    let Some((selected, selected_entry, selected_id)) = resolved.first() else {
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

    let selected_id = if matches!(selected, BootCandidate::Trial { .. }) {
        let active_fallback = resolved
            .iter()
            .find_map(|(candidate, entry, id)| {
                matches!(candidate, BootCandidate::Active { .. }).then_some((entry, id))
            })
            .ok_or(SelectorError::ActiveFallbackMissing)?;
        if counted_entry(active_fallback.0) {
            return Err(SelectorError::InvalidEntryName);
        }
        active_fallback.1
    } else {
        selected_id
    };

    Ok(format!(
        "default {selected_id}\ntimeout 0\nconsole-mode keep\n"
    ))
}

/// Return the one-shot selector pattern for a pending development trial.
/// systemd-boot 255 retains counted suffixes in Type #2 entry IDs, while 259
/// strips them; the lowercase glob matches both forms. The persistent loader
/// default remains on the active generation so the next reboot falls back.
pub fn render_loader_entry_oneshot(
    transaction: &UpdateTransaction,
    floor_authority: &mut impl ProtectedRollbackFloor,
) -> Result<Option<String>, SelectorError> {
    verify_candidate_floor(transaction, floor_authority)?;
    let Some((BootCandidate::Trial { .. }, intent)) = transaction
        .development_candidate_descriptors()?
        .into_iter()
        .find(|(candidate, _)| matches!(candidate, BootCandidate::Trial { .. }))
    else {
        return Ok(None);
    };
    let stable_name = Path::new(&intent.artifact_path)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| valid_entry_name(name))
        .ok_or(SelectorError::InvalidEntryName)?;
    if counted_entry(stable_name) || stable_name.contains('+') {
        return Err(SelectorError::InvalidEntryName);
    }
    let stem = stable_name
        .strip_suffix(".efi")
        .ok_or(SelectorError::InvalidEntryName)?;
    Ok(Some(format!("{}*.efi", stem.to_ascii_lowercase())))
}

/// Set the systemd-boot one-shot entry for a pending development trial.
/// Attribute bits follow the efivarfs format; the value is UTF-16LE plus NUL.
pub fn write_loader_entry_oneshot(
    transaction: &UpdateTransaction,
    efivars_dir: impl AsRef<Path>,
    floor_authority: &mut impl ProtectedRollbackFloor,
) -> Result<Option<PathBuf>, SelectorError> {
    const VARIABLE: &str = "LoaderEntryOneShot-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";
    let Some(pattern) = render_loader_entry_oneshot(transaction, floor_authority)? else {
        return Ok(None);
    };
    let efivars_dir = efivars_dir.as_ref();
    let directory = fs::symlink_metadata(efivars_dir)?;
    if directory.file_type().is_symlink()
        || !directory.is_dir()
        || directory.uid() != unsafe { libc::geteuid() }
    {
        return Err(SelectorError::UnsafeEfivars);
    }
    let target = efivars_dir.join(VARIABLE);
    if let Ok(metadata) = fs::symlink_metadata(&target) {
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(SelectorError::UnsafeEfivars);
        }
    }
    let mut options = OpenOptions::new();
    options
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let mut data = 7_u32.to_le_bytes().to_vec();
    for unit in pattern.encode_utf16().chain(std::iter::once(0)) {
        data.extend_from_slice(&unit.to_le_bytes());
    }
    options.open(&target)?.write_all(&data)?;
    Ok(Some(target))
}

/// Atomically replace `loader/loader.conf` beneath an already mounted ESP and
/// flush the containing filesystem before returning on Linux. The ESP and its
/// parent directories must be owned by the calling UID.
pub fn write_loader_conf(
    transaction: &UpdateTransaction,
    esp_root: impl AsRef<Path>,
    floor_authority: &mut impl ProtectedRollbackFloor,
) -> Result<PathBuf, SelectorError> {
    let esp_root = canonical_esp_root(esp_root.as_ref())?;
    let contents = render_loader_conf(transaction, &esp_root, floor_authority)?;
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
    use crate::generation::{GenerationEnvelope, PqcGenerationIntent};
    use crate::platform_update_authority::{
        BootMetadataSnapshot, RollbackFloorAdvance, RollbackFloorState,
    };
    use crate::update_transaction::{
        TrialOutcomeAttestation, TrialOutcomeDecision, TrialOutcomeTrustKey, UpdateTrust,
    };
    use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
    use ed25519_dalek::SigningKey;
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;

    struct TestFloor(RollbackFloorState);

    impl ProtectedRollbackFloor for TestFloor {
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

    fn test_floor(transaction: &UpdateTransaction) -> TestFloor {
        let active = transaction.active_intent();
        TestFloor(RollbackFloorState {
            rollback_index: active.rollback_index,
            generation_id: active.generation_id.clone(),
            artifact_sha256: active.artifact_sha256.clone(),
        })
    }

    fn render_loader_conf(
        transaction: &UpdateTransaction,
        root: impl AsRef<Path>,
    ) -> Result<String, SelectorError> {
        super::render_loader_conf(transaction, root, &mut test_floor(transaction))
    }

    fn render_loader_entry_oneshot(
        transaction: &UpdateTransaction,
    ) -> Result<Option<String>, SelectorError> {
        super::render_loader_entry_oneshot(transaction, &mut test_floor(transaction))
    }

    fn write_loader_conf(
        transaction: &UpdateTransaction,
        root: impl AsRef<Path>,
    ) -> Result<PathBuf, SelectorError> {
        super::write_loader_conf(transaction, root, &mut test_floor(transaction))
    }

    fn write_loader_entry_oneshot(
        transaction: &UpdateTransaction,
        efivars: impl AsRef<Path>,
    ) -> Result<Option<PathBuf>, SelectorError> {
        super::write_loader_entry_oneshot(transaction, efivars, &mut test_floor(transaction))
    }

    fn fixture(label: &str) -> (PathBuf, UpdateTransaction, SigningKey) {
        fixture_with_indexes(label, 1, 2)
    }

    fn fixture_with_indexes(
        label: &str,
        active_index: u64,
        recovery_index: u64,
    ) -> (PathBuf, UpdateTransaction, SigningKey) {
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
        let active = signed_intent_with_index(
            &root,
            "ozma-A.efi",
            "ozma-A.efi",
            "active-a",
            active_index,
            &key,
        );
        let recovery = signed_intent_with_index(
            &root,
            "ozma-recovery.efi",
            "ozma-recovery.efi",
            "recovery-r",
            recovery_index,
            &key,
        );
        let transaction = UpdateTransaction::initialize_with_trust(
            root.join("update-journal.json"),
            unsafe { libc::geteuid() },
            trust(&key),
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
    ) -> GenerationEnvelope {
        signed_intent_with_index(
            root,
            file,
            boot_entry,
            id,
            if id == "active-a" { 1 } else { 2 },
            key,
        )
    }

    fn signed_intent_with_index(
        root: &Path,
        file: &str,
        boot_entry: &str,
        id: &str,
        rollback_index: u64,
        key: &SigningKey,
    ) -> GenerationEnvelope {
        let path = root.join("EFI/Ozma/slots").join(file);
        let bytes = format!("signed UKI fixture {id}").into_bytes();
        fs::write(&path, &bytes).unwrap();
        fs::write(root.join("EFI/Linux").join(boot_entry), &bytes).unwrap();
        let mut intent = PqcGenerationIntent {
            version: 2,
            signature_algorithm: "ml-dsa-65-v1".into(),
            signer_key_id: String::new(),
            generation_id: id.into(),
            rollback_index,
            artifact_path: path.display().to_string(),
            artifact_sha256: format!("{:x}", Sha256::digest(&bytes)),
            signature_hex: String::new(),
        };
        intent
            .sign_with_seed(key.verifying_key().as_bytes())
            .unwrap();
        intent.into()
    }

    fn trust(key: &SigningKey) -> UpdateTrust {
        let generation =
            PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, key.verifying_key().as_bytes()).unwrap();
        let mut outcome_seed = *key.verifying_key().as_bytes();
        outcome_seed[0] ^= 0xa5;
        let outcome = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &outcome_seed).unwrap();
        UpdateTrust::with_outcome_signer(
            crate::generation::GenerationTrustKey::MlDsa65(
                generation.public_key().as_ref().to_vec(),
            ),
            TrialOutcomeTrustKey::MlDsa65(outcome.public_key().as_ref().to_vec()),
        )
    }

    #[test]
    fn selector_fails_closed_for_missing_or_advanced_floor_before_writing() {
        let (root, transaction, _key) = fixture("rollback-floor-denial");
        let mut unavailable = crate::platform_update_authority::UnavailablePlatformRollbackFloor;
        assert!(matches!(
            super::write_loader_conf(&transaction, &root, &mut unavailable),
            Err(SelectorError::Platform(PlatformUpdateError::Unavailable))
        ));
        assert!(!root.join("loader/loader.conf").exists());

        let efivars = root.join("efivars");
        fs::create_dir(&efivars).unwrap();
        fs::set_permissions(&efivars, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(
            super::write_loader_entry_oneshot(&transaction, &efivars, &mut unavailable),
            Err(SelectorError::Platform(PlatformUpdateError::Unavailable))
        ));
        assert_eq!(fs::read_dir(&efivars).unwrap().count(), 0);

        let mut advanced = TestFloor(RollbackFloorState {
            rollback_index: 2,
            generation_id: "floor-generation".into(),
            artifact_sha256: "f".repeat(64),
        });
        assert!(matches!(
            super::render_loader_conf(&transaction, &root, &mut advanced),
            Err(SelectorError::Platform(PlatformUpdateError::RollbackDenied))
        ));
        assert!(!root.join("loader/loader.conf").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn selector_checks_floor_for_active_trial_and_recovery_identity() {
        fn assert_denied(
            label: &str,
            active_index: u64,
            recovery_index: u64,
            trial_index: Option<u64>,
            floor_index: u64,
        ) {
            let (root, mut transaction, key) =
                fixture_with_indexes(label, active_index, recovery_index);
            if let Some(index) = trial_index {
                let trial = signed_intent_with_index(
                    &root,
                    "ozma-B.efi",
                    "ozma-b+1-0.efi",
                    "trial-b",
                    index,
                    &key,
                );
                transaction.begin_trial(trial).unwrap();
            }
            let mut floor = TestFloor(RollbackFloorState {
                rollback_index: floor_index,
                generation_id: "floor-generation".into(),
                artifact_sha256: "f".repeat(64),
            });
            assert!(matches!(
                super::render_loader_conf(&transaction, &root, &mut floor),
                Err(SelectorError::Platform(PlatformUpdateError::RollbackDenied))
            ));
            assert!(!root.join("loader/loader.conf").exists());
            fs::remove_dir_all(root).unwrap();
        }

        // Each candidate is the one at or below the proposed floor while the
        // other candidates are newer. Equal-index tests use a different
        // floor identity, exercising the signed generation and digest binding.
        assert_denied("active-below-floor", 1, 3, None, 2);
        assert_denied("trial-below-floor", 3, 3, Some(1), 2);
        assert_denied("recovery-below-floor", 3, 1, None, 2);
        assert_denied("active-floor-identity", 1, 3, None, 1);
        assert_denied("trial-floor-identity", 3, 3, Some(2), 2);
        assert_denied("recovery-floor-identity", 3, 2, None, 2);
    }

    #[test]
    fn selects_signed_counted_trial_then_active_after_rollback_and_reopen() {
        let (root, mut transaction, key) = fixture("trial-fallback");
        let trial = signed_intent(&root, "ozma-B.efi", "ozma-b+1-0.efi", "trial-b", &key);
        transaction.begin_trial(trial).unwrap();
        assert_eq!(
            render_loader_conf(&transaction, &root).unwrap(),
            "default ozma-a.efi\ntimeout 0\nconsole-mode keep\n"
        );
        assert_eq!(
            render_loader_entry_oneshot(&transaction)
                .unwrap()
                .as_deref(),
            Some("ozma-b*.efi")
        );

        transaction.rollback_trial(true).unwrap();
        drop(transaction);
        let recovered = UpdateTransaction::open_with_trust(
            root.join("update-journal.json"),
            unsafe { libc::geteuid() },
            trust(&key),
        )
        .unwrap();
        assert_eq!(
            render_loader_conf(&recovered, &root).unwrap(),
            "default ozma-a.efi\ntimeout 0\nconsole-mode keep\n"
        );
        assert_eq!(render_loader_entry_oneshot(&recovered).unwrap(), None);
        let target = write_loader_conf(&recovered, &root).unwrap();
        assert_eq!(
            fs::read_to_string(target).unwrap(),
            render_loader_conf(&recovered, &root).unwrap()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn writes_utf16_one_shot_trial_selector_with_active_default() {
        let (root, mut transaction, key) = fixture("one-shot-trial-selector");
        let trial = signed_intent(&root, "ozma-B.efi", "ozma-b+1-0.efi", "trial-b", &key);
        transaction.begin_trial(trial).unwrap();
        assert_eq!(
            render_loader_conf(&transaction, &root).unwrap(),
            "default ozma-a.efi\ntimeout 0\nconsole-mode keep\n"
        );
        let efivars = root.join("efivars");
        fs::create_dir(&efivars).unwrap();
        fs::set_permissions(&efivars, fs::Permissions::from_mode(0o700)).unwrap();
        let variable = write_loader_entry_oneshot(&transaction, &efivars)
            .unwrap()
            .unwrap();
        assert_eq!(
            variable.file_name().unwrap(),
            "LoaderEntryOneShot-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
        );
        let mut expected = 7_u32.to_le_bytes().to_vec();
        for unit in "ozma-b*.efi".encode_utf16().chain(std::iter::once(0)) {
            expected.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(fs::read(variable).unwrap(), expected);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_tampered_trial_artifact_before_selector_update() {
        let (root, mut transaction, key) = fixture("tampered-trial");
        let trial = signed_intent(&root, "ozma-B.efi", "ozma-b+1-0.efi", "trial-b", &key);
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
        let trial = signed_intent(&root, "ozma-B.efi", "ozma-b+1-0.efi", "trial-b", &key);
        let stable_path = PathBuf::from(&trial.artifact_path);
        let trial_digest = trial.artifact_sha256.clone();
        transaction.begin_trial(trial).unwrap();
        let counted = root.join("EFI/Linux/ozma-b+1-0.efi");
        fs::rename(&counted, root.join("EFI/Linux/ozma-b+0-1.efi")).unwrap();
        let mut outcome = TrialOutcomeAttestation {
            version: 2,
            signature_algorithm: Some("ml-dsa-65-v1".into()),
            signer_key_id: Some(String::new()),
            based_on_revision: transaction.revision(),
            generation_id: "trial-b".into(),
            artifact_sha256: trial_digest,
            boot_attempt_id: "qemu-attempt-1".into(),
            decision: TrialOutcomeDecision::HealthApproved,
            signature_hex: String::new(),
        };
        let mut outcome_seed = *key.verifying_key().as_bytes();
        outcome_seed[0] ^= 0xa5;
        outcome.sign_with_ml_dsa_seed(&outcome_seed).unwrap();
        transaction.apply_trial_outcome(outcome).unwrap();
        assert_eq!(transaction.active_generation(), "trial-b");
        assert!(transaction.trial_generation().is_none());
        assert!(stable_path.exists());

        drop(transaction);
        let recovered = UpdateTransaction::open_with_trust(
            root.join("update-journal.json"),
            unsafe { libc::geteuid() },
            trust(&key),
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
        let trial = signed_intent(&root, "ozma-B.efi", "ozma-b+1-0.efi", "trial-b", &key);
        transaction.begin_trial(trial).unwrap();
        fs::write(root.join("EFI/Linux/ozma-b+1-0.efi"), b"different UKI").unwrap();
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
