//! Development-only key and signer for portable-app v2 manifest envelopes.
//!
//! Usage:
//!   sign-portable-app keygen PRIVATE_KEY_FILE
//!   sign-portable-app sign MANIFEST.json EXECUTABLE PRIVATE_KEY_FILE ENVELOPE.json
//!
//! The key file is a raw 32-byte Ed25519 seed and is created owner-only. This
//! utility does not provide hardware key custody, signer authorization,
//! rotation, production key provisioning, or runtime app policy.

use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use ed25519_dalek::SigningKey;
use ozmad::portable_app::{PortableAppManifest, SignedManifestEnvelope};
use sha2::{Digest, Sha256};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroize;

const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_EXECUTABLE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("keygen") => {
            let path = PathBuf::from(args.next().ok_or("missing private key path")?);
            if args.next().is_some() {
                return Err("too many arguments".into());
            }
            let mut seed = SecretSeed([0u8; 32]);
            random_bytes(&mut seed.0)?;
            let key = SigningKey::from_bytes(&seed.0);
            publish_new_file(&path, &seed.0, 0o600)?;
            println!("public_key_hex={}", hex(key.verifying_key().as_bytes()));
        }
        Some("keygen-ml-dsa") => {
            let path = PathBuf::from(args.next().ok_or("missing private key path")?);
            if args.next().is_some() {
                return Err("too many arguments".into());
            }
            let mut seed = SecretSeed([0u8; 32]);
            random_bytes(&mut seed.0)?;
            let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed.0)
                .map_err(|_| invalid("cannot derive ML-DSA-65 key"))?;
            publish_new_file(&path, &seed.0, 0o600)?;
            println!("signature_algorithm=ml-dsa-65-v1");
            println!(
                "signer_key_id=portable-app-{:x}",
                Sha256::digest(key.public_key().as_ref())
            );
            println!("public_key_hex={}", hex(key.public_key().as_ref()));
        }
        Some("sign") => {
            let manifest_path = PathBuf::from(args.next().ok_or("missing manifest path")?);
            let executable_path = PathBuf::from(args.next().ok_or("missing executable path")?);
            let key_path = PathBuf::from(args.next().ok_or("missing private key path")?);
            let output_path = PathBuf::from(args.next().ok_or("missing output envelope path")?);
            if args.next().is_some() {
                return Err("too many arguments".into());
            }

            let manifest_bytes = read_regular_bounded(&manifest_path, MAX_MANIFEST_BYTES)?;
            let manifest: PortableAppManifest = serde_json::from_slice(&manifest_bytes)?;
            manifest
                .validate()
                .map_err(|error| invalid(&format!("invalid portable-app manifest: {error:?}")))?;
            let digest = hash_executable(&executable_path)?;
            let seed = SecretSeed(read_private_key(&key_path)?);
            let key = SigningKey::from_bytes(&seed.0);
            let envelope =
                SignedManifestEnvelope::sign_reusable_for_development(&manifest, digest, &key)
                    .map_err(|error| invalid(&format!("cannot sign manifest: {error:?}")))?;
            let envelope_bytes = serde_json::to_vec_pretty(&envelope)?;
            publish_new_file(&output_path, &envelope_bytes, 0o600)?;
            println!(
                "signer_public_key_hex={}",
                hex(key.verifying_key().as_bytes())
            );
            println!("executable_sha256={}", hex(&digest));
        }
        Some("sign-ml-dsa") => {
            let manifest_path = PathBuf::from(args.next().ok_or("missing manifest path")?);
            let executable_path = PathBuf::from(args.next().ok_or("missing executable path")?);
            let key_path = PathBuf::from(args.next().ok_or("missing private key path")?);
            let output_path = PathBuf::from(args.next().ok_or("missing output envelope path")?);
            if args.next().is_some() {
                return Err("too many arguments".into());
            }

            let manifest_bytes = read_regular_bounded(&manifest_path, MAX_MANIFEST_BYTES)?;
            let manifest: PortableAppManifest = serde_json::from_slice(&manifest_bytes)?;
            manifest
                .validate()
                .map_err(|error| invalid(&format!("invalid portable-app manifest: {error:?}")))?;
            let digest = hash_executable(&executable_path)?;
            let seed = SecretSeed(read_private_key(&key_path)?);
            let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed.0)
                .map_err(|_| invalid("cannot load ML-DSA-65 seed"))?;
            let envelope = SignedManifestEnvelope::sign_reusable_ml_dsa65_for_development(
                &manifest, digest, &key,
            )
            .map_err(|error| invalid(&format!("cannot sign ML-DSA manifest: {error:?}")))?;
            let envelope_bytes = serde_json::to_vec_pretty(&envelope)?;
            publish_new_file(&output_path, &envelope_bytes, 0o600)?;
            println!("signature_algorithm=ml-dsa-65-v1");
            println!(
                "signer_key_id={}",
                envelope.signer_key_id.as_deref().unwrap_or_default()
            );
            println!("signer_public_key_hex={}", hex(key.public_key().as_ref()));
            println!("executable_sha256={}", hex(&digest));
        }
        _ => {
            return Err("usage: sign-portable-app keygen PRIVATE_KEY_FILE | keygen-ml-dsa PRIVATE_KEY_FILE | sign MANIFEST.json EXECUTABLE PRIVATE_KEY_FILE ENVELOPE.json | sign-ml-dsa MANIFEST.json EXECUTABLE PRIVATE_KEY_FILE ENVELOPE.json".into());
        }
    }
    Ok(())
}

fn read_regular_bounded(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > limit {
        return Err(invalid("input must be a bounded regular file"));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit || bytes.len() as u64 != metadata.len() {
        return Err(invalid("input changed or exceeded its size limit"));
    }
    Ok(bytes)
}

fn read_private_key(path: &Path) -> io::Result<[u8; 32]> {
    let path = absolute_path(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| invalid("private key has no parent directory"))?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    if !parent_metadata.is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.uid() != unsafe { libc::geteuid() }
        || parent_metadata.mode() & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "signing key parent must be owner-owned and non-writable by others",
        ));
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let mut file = options.open(path)?;
    let metadata = file.metadata()?;
    let owner = unsafe { libc::geteuid() };
    if !metadata.is_file()
        || metadata.uid() != owner
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
        || metadata.len() != 32
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "signing key must be an owner-owned private 32-byte regular file",
        ));
    }
    let mut seed = [0u8; 32];
    file.read_exact(&mut seed)?;
    Ok(seed)
}

fn hash_executable(path: &Path) -> io::Result<[u8; 32]> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = options.open(path)?;
    let before = file.metadata()?;
    if !before.is_file() || before.len() > MAX_EXECUTABLE_BYTES {
        return Err(invalid(
            "executable must be a regular file no larger than 2 GiB",
        ));
    }
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total = total
            .checked_add(read as u64)
            .ok_or_else(|| invalid("executable size overflow"))?;
        if total > MAX_EXECUTABLE_BYTES {
            return Err(invalid("executable exceeds 2 GiB limit"));
        }
        hasher.update(&buffer[..read]);
    }
    let after = file.metadata()?;
    if total != before.len()
        || after.len() != before.len()
        || after.mtime() != before.mtime()
        || after.ctime() != before.ctime()
    {
        return Err(invalid("executable changed while hashing"));
    }
    Ok(hasher.finalize().into())
}

fn publish_new_file(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let final_path = absolute_path(path)?;
    let parent = final_path
        .parent()
        .ok_or_else(|| invalid("output has no parent directory"))?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    let owner = unsafe { libc::geteuid() };
    if !parent_metadata.is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.uid() != owner
        || parent_metadata.mode() & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "output parent must be an owner-owned, non-writable directory",
        ));
    }
    let name = final_path
        .file_name()
        .ok_or_else(|| invalid("output has no file name"))?;
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temporary = parent.join(format!(
        ".{}.{}.{}.tmp",
        name.to_string_lossy(),
        std::process::id(),
        sequence
    ));
    let mut options = OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let mut file = options.open(&temporary)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        // Linking is atomic and fails if the destination already exists; this
        // publishes without replacing a key or envelope from an earlier run.
        fs::hard_link(&temporary, &final_path)?;
        fs::remove_file(&temporary)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn absolute_path(path: &Path) -> io::Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()?.join(path)
    };
    let parent = absolute
        .parent()
        .ok_or_else(|| invalid("output has no parent directory"))?;
    let canonical = fs::canonicalize(parent)?;
    if canonical != parent {
        return Err(invalid("output parent must not contain symlink components"));
    }
    Ok(absolute)
}

fn random_bytes(bytes: &mut [u8]) -> io::Result<()> {
    let mut filled = 0;
    while filled < bytes.len() {
        // SAFETY: the slice has writable storage for the remaining byte count.
        let result = unsafe {
            libc::getrandom(bytes[filled..].as_mut_ptr().cast(), bytes.len() - filled, 0)
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if result == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "getrandom returned no bytes",
            ));
        }
        filled += result as usize;
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

struct SecretSeed([u8; 32]);

impl Drop for SecretSeed {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ozmad::portable_app::{
        HostCapabilities, ManifestChallengeProof, ReplayGuard, SettingsManifest,
        PRIVATE_SETTINGS_CAPABILITY,
    };
    use std::collections::BTreeSet;
    use std::os::unix::fs::PermissionsExt;

    static TEST_DIR: AtomicU64 = AtomicU64::new(0);

    fn private_dir() -> PathBuf {
        let id = TEST_DIR.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!(
            "ozma-sign-portable-app-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn sample_manifest() -> PortableAppManifest {
        PortableAppManifest {
            manifest_version: 1,
            app_id: "org.ozma.signer-test".into(),
            required_capabilities: vec![PRIVATE_SETTINGS_CAPABILITY.into()],
            optional_capabilities: vec![],
            settings: Some(SettingsManifest {
                namespace: "org.ozma.signer-test.private".into(),
                max_value_bytes: 4096,
            }),
            max_log_bytes: 4096,
            log_limits: None,
        }
    }

    #[test]
    fn generated_key_and_signed_manifest_verify_against_executable_digest() {
        let dir = private_dir();
        let key_path = dir.join("signing.key");
        let manifest_path = dir.join("manifest.json");
        let executable_path = dir.join("app.bin");
        let envelope_path = dir.join("envelope.json");
        let manifest = sample_manifest();
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        fs::write(&executable_path, b"fixture executable").unwrap();

        let mut seed = SecretSeed([0u8; 32]);
        random_bytes(&mut seed.0).unwrap();
        let signing_key = SigningKey::from_bytes(&seed.0);
        publish_new_file(&key_path, &seed.0, 0o600).unwrap();
        let loaded_seed = SecretSeed(read_private_key(&key_path).unwrap());
        let loaded_key = SigningKey::from_bytes(&loaded_seed.0);
        let envelope = SignedManifestEnvelope::sign_reusable_for_development(
            &manifest,
            hash_executable(&executable_path).unwrap(),
            &loaded_key,
        )
        .unwrap();
        publish_new_file(
            &envelope_path,
            &serde_json::to_vec(&envelope).unwrap(),
            0o600,
        )
        .unwrap();
        let decoded: SignedManifestEnvelope = serde_json::from_slice(
            &read_regular_bounded(&envelope_path, MAX_MANIFEST_BYTES).unwrap(),
        )
        .unwrap();
        let nonce = [9; 32];
        let host = HostCapabilities {
            supported: BTreeSet::from([PRIVATE_SETTINGS_CAPABILITY.to_owned()]),
            max_log_bytes: 4096,
            log_limits: ozmaos_session_contracts::SessionLogLimits {
                max_record_bytes: 4096,
                max_records_per_minute: 40,
                max_total_bytes_per_minute: 4096,
            },
            max_setting_value_bytes: 4096,
        };
        let mut replay = ReplayGuard::with_capacity(2);
        let proof = ManifestChallengeProof::for_host_challenge(&decoded, nonce);
        decoded
            .verify_reusable_and_negotiate(
                hash_executable(&executable_path).unwrap(),
                proof,
                nonce,
                &signing_key.verifying_key(),
                &host,
                &mut replay,
            )
            .unwrap();
        assert_eq!(
            decoded.verify_reusable_and_negotiate(
                [0; 32],
                ManifestChallengeProof::for_host_challenge(&decoded, [10; 32]),
                [10; 32],
                &signing_key.verifying_key(),
                &host,
                &mut ReplayGuard::with_capacity(2),
            ),
            Err(ozmad::portable_app::ManifestError::BindingMismatch)
        );
        assert_eq!(
            fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::metadata(&key_path).unwrap().uid(), unsafe {
            libc::geteuid()
        });
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn private_key_loader_rejects_group_readable_or_linked_key_files() {
        let dir = private_dir();
        let key_path = dir.join("signing.key");
        publish_new_file(&key_path, &[7; 32], 0o600).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(
            read_private_key(&key_path).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        let link_path = dir.join("signing-link.key");
        fs::hard_link(&key_path, &link_path).unwrap();
        assert_eq!(
            read_private_key(&link_path).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn key_and_envelope_outputs_are_never_overwritten() {
        let dir = private_dir();
        let path = dir.join("output");
        fs::write(&path, b"existing").unwrap();
        assert_eq!(
            publish_new_file(&path, b"replacement", 0o600)
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(path).unwrap(), b"existing");
        let _ = fs::remove_dir_all(dir);
    }
}
