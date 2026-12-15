//! Root-owned algorithm selection for Core generation verification.
//!
//! This policy authenticates a public key and algorithm profile only. It does
//! not decide whether a generation may be activated, enforce rollback floors,
//! or write platform boot metadata; callers must apply those policies before
//! publishing or selecting a generation.

use crate::generation::{GenerationTrustKey, PqcGenerationIntent, ML_DSA_65_PUBLIC_KEY_BYTES};
use ed25519_dalek::VerifyingKey;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

pub const CORE_GENERATION_TRUST_POLICY_PATH: &str = "/etc/ozma/core-generation-trust.json";
const MAX_POLICY_BYTES: u64 = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerationAlgorithm {
    Ed25519V1,
    MlDsa65V1,
}

impl GenerationAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519V1 => "ed25519-v1",
            Self::MlDsa65V1 => "ml-dsa-65-v1",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CoreGenerationTrustPolicy {
    algorithm: GenerationAlgorithm,
    key_id: String,
    trust_key: GenerationTrustKey,
}

impl CoreGenerationTrustPolicy {
    /// Load a strict root-owned trust file. The configured owner is normally
    /// UID 0; it is injectable for isolated tests and image construction.
    pub fn load(path: &Path, expected_owner_uid: u32) -> io::Result<Self> {
        let parent = path
            .parent()
            .ok_or_else(|| invalid("policy has no parent"))?;
        let parent_metadata = fs::symlink_metadata(parent)?;
        if !parent_metadata.is_dir()
            || parent_metadata.file_type().is_symlink()
            || parent_metadata.uid() != expected_owner_uid
            || parent_metadata.mode() & 0o022 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "generation trust policy parent is not trusted",
            ));
        }

        let mut options = OpenOptions::new();
        options
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        let file = options.open(path)?;
        Self::from_open_file(file, expected_owner_uid)
    }

    fn from_open_file(mut file: File, expected_owner_uid: u32) -> io::Result<Self> {
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != expected_owner_uid
            || metadata.mode() & 0o777 != 0o600
            || metadata.nlink() != 1
            || metadata.len() > MAX_POLICY_BYTES
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "generation trust policy must be a bounded owner-only single-link regular file",
            ));
        }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.by_ref()
            .take(MAX_POLICY_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_POLICY_BYTES {
            return Err(invalid("generation trust policy exceeds size bound"));
        }
        let config: PolicyFile = serde_json::from_slice(&bytes).map_err(invalid)?;
        if config.format != 1 {
            return Err(invalid("unsupported generation trust policy format"));
        }

        let key = decode_hex(&config.public_key_hex)?;
        let expected_id = PqcGenerationIntent::signer_key_id(&key);
        if config.key_id != expected_id {
            return Err(invalid("generation trust policy key ID does not match key"));
        }

        let (algorithm, trust_key) = match config.algorithm.as_str() {
            "ed25519-v1" => {
                let bytes: [u8; 32] = key
                    .try_into()
                    .map_err(|_| invalid("Ed25519 key length is invalid"))?;
                VerifyingKey::from_bytes(&bytes).map_err(invalid)?;
                (
                    GenerationAlgorithm::Ed25519V1,
                    GenerationTrustKey::Ed25519(bytes),
                )
            }
            "ml-dsa-65-v1" => {
                if key.len() != ML_DSA_65_PUBLIC_KEY_BYTES {
                    return Err(invalid("ML-DSA-65 key length is invalid"));
                }
                (
                    GenerationAlgorithm::MlDsa65V1,
                    GenerationTrustKey::MlDsa65(key),
                )
            }
            _ => return Err(invalid("unsupported generation signature algorithm")),
        };

        Ok(Self {
            algorithm,
            key_id: config.key_id,
            trust_key,
        })
    }

    pub fn algorithm(&self) -> GenerationAlgorithm {
        self.algorithm
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn trust_key(&self) -> &GenerationTrustKey {
        &self.trust_key
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    format: u32,
    algorithm: String,
    key_id: String,
    public_key_hex: String,
}

fn decode_hex(input: &str) -> io::Result<Vec<u8>> {
    if input.is_empty()
        || !input.len().is_multiple_of(2)
        || !input.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(invalid("generation public key has invalid hex encoding"));
    }
    (0..input.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&input[index..index + 2], 16)
                .map_err(|_| invalid("generation public key has invalid hex encoding"))
        })
        .collect()
}

fn invalid(message: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

/// Canonical key ID syntax used by trust policy files for either profile.
pub fn generation_key_id(public_key: &[u8]) -> String {
    format!("core-gen-{:x}", Sha256::digest(public_key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
    use ed25519_dalek::SigningKey;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn private_dir() -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "ozma-core-generation-policy-{}-{}-{}",
            unsafe { libc::geteuid() },
            std::process::id(),
            TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn write_config(
        dir: &Path,
        algorithm: &str,
        key_id: &str,
        key_hex: &str,
    ) -> std::path::PathBuf {
        let path = dir.join("trust.json");
        let content = serde_json::json!({
            "format": 1,
            "algorithm": algorithm,
            "key_id": key_id,
            "public_key_hex": key_hex,
        });
        fs::write(&path, serde_json::to_vec(&content).unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn root_policy_binds_profile_to_validated_key_and_key_id() {
        let owner = unsafe { libc::geteuid() };
        let dir = private_dir();
        let key = SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes();
        let key_id = generation_key_id(&key);
        let path = write_config(&dir, "ed25519-v1", &key_id, &hex(&key));
        let policy = CoreGenerationTrustPolicy::load(&path, owner).unwrap();
        assert_eq!(policy.algorithm(), GenerationAlgorithm::Ed25519V1);
        assert_eq!(policy.algorithm().as_str(), "ed25519-v1");
        assert_eq!(policy.key_id(), key_id);
        assert!(matches!(policy.trust_key(), GenerationTrustKey::Ed25519(_)));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn root_policy_rejects_unknown_profile_mismatched_key_id_and_unsafe_mode() {
        let owner = unsafe { libc::geteuid() };
        let dir = private_dir();
        let key = SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes();
        let key_id = generation_key_id(&key);

        let unknown = write_config(&dir, "future-v1", &key_id, &hex(&key));
        assert!(CoreGenerationTrustPolicy::load(&unknown, owner).is_err());
        fs::remove_file(&unknown).unwrap();

        let mismatched = write_config(&dir, "ed25519-v1", "core-gen-wrong", &hex(&key));
        assert!(CoreGenerationTrustPolicy::load(&mismatched, owner).is_err());
        fs::remove_file(&mismatched).unwrap();

        let unsafe_mode = write_config(&dir, "ed25519-v1", &key_id, &hex(&key));
        fs::set_permissions(&unsafe_mode, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(CoreGenerationTrustPolicy::load(&unsafe_mode, owner).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn root_policy_loads_ml_dsa_profile_and_matches_its_domain_key_id() {
        let owner = unsafe { libc::geteuid() };
        let dir = private_dir();
        let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[0x37; 32]).unwrap();
        let public_key = key.public_key().as_ref();
        let key_id = generation_key_id(public_key);
        let path = write_config(&dir, "ml-dsa-65-v1", &key_id, &hex(public_key));
        let policy = CoreGenerationTrustPolicy::load(&path, owner).unwrap();
        assert_eq!(policy.algorithm(), GenerationAlgorithm::MlDsa65V1);
        assert_eq!(policy.key_id(), key_id);
        assert!(matches!(policy.trust_key(), GenerationTrustKey::MlDsa65(_)));
        fs::remove_dir_all(&dir).unwrap();
    }
}
