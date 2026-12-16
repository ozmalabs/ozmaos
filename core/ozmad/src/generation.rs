//! Bounded validation for a staged Core generation intent.
//!
//! This module verifies artifact digests and ML-DSA-65 signatures over
//! canonical, domain-separated generation statements using caller-pinned keys.
//! Key authorization/rotation, measured boot, actual slot selection, and
//! trustworthy trial-health appraisal remain platform-verifier/bootloader
//! responsibilities. The separate update transaction models signed outcome
//! metadata but does not establish those platform guarantees.

use aws_lc_rs::signature::{
    KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

pub const MAX_DESCRIPTOR_BYTES: usize = 64 * 1024;
pub const MAX_ARTIFACT_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const ML_DSA_65_PUBLIC_KEY_BYTES: usize = 1952;
pub const ML_DSA_65_SIGNATURE_BYTES: usize = 3309;
pub const ML_DSA_65_PROFILE_ID: &str = "core-generation-v2";

/// Version 2 generation envelope using the sibling Ozma `ml-dsa-65-v1`
/// signature profile. Runtime descriptors require all algorithm and signer
/// fields and a signed nonzero rollback index; v1 data is retained only as raw
/// rejection-test evidence.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PqcGenerationIntent {
    pub version: u32,
    pub signature_algorithm: String,
    pub signer_key_id: String,
    pub generation_id: String,
    /// Monotonic image version covered by the Core-generation signature.
    pub rollback_index: u64,
    pub artifact_path: String,
    pub artifact_sha256: String,
    pub signature_hex: String,
}

/// Persisted, ML-DSA-tagged generation envelope accepted by the A/B journal.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationEnvelope {
    pub version: u32,
    pub generation_id: String,
    /// Signed monotonic image version used for platform-floor comparison.
    pub rollback_index: u64,
    pub artifact_path: String,
    pub artifact_sha256: String,
    pub signature_hex: String,
    pub signature_algorithm: String,
    pub signer_key_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub enum GenerationTrustKey {
    MlDsa65(Vec<u8>),
}

impl GenerationTrustKey {
    pub fn verify(&self, envelope: &GenerationEnvelope) -> Result<ValidationReport, IntentError> {
        match self {
            Self::MlDsa65(key) if envelope.signature_algorithm == "ml-dsa-65-v1" => {
                envelope.as_pqc().verify_with_pinned_key(key)
            }
            _ => Err(IntentError::InvalidSignature),
        }
    }
}

impl GenerationEnvelope {
    fn as_pqc(&self) -> PqcGenerationIntent {
        PqcGenerationIntent {
            version: self.version,
            signature_algorithm: self.signature_algorithm.clone(),
            signer_key_id: self.signer_key_id.clone(),
            generation_id: self.generation_id.clone(),
            rollback_index: self.rollback_index,
            artifact_path: self.artifact_path.clone(),
            artifact_sha256: self.artifact_sha256.clone(),
            signature_hex: self.signature_hex.clone(),
        }
    }
}

impl From<PqcGenerationIntent> for GenerationEnvelope {
    fn from(value: PqcGenerationIntent) -> Self {
        Self {
            version: value.version,
            generation_id: value.generation_id,
            rollback_index: value.rollback_index,
            artifact_path: value.artifact_path,
            artifact_sha256: value.artifact_sha256,
            signature_hex: value.signature_hex,
            signature_algorithm: value.signature_algorithm,
            signer_key_id: value.signer_key_id,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationReport {
    pub valid: bool,
    pub digest: String,
    pub bytes: u64,
}

#[derive(Debug)]
pub enum IntentError {
    Io(std::io::Error),
    TooLarge,
    InvalidDescriptor,
    UnsupportedVersion(u32),
    InvalidField(&'static str),
    ArtifactTooLarge,
    DigestMismatch,
    InvalidSignatureEncoding,
    InvalidSignature,
}

impl std::fmt::Display for IntentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "generation I/O failed: {error}"),
            Self::TooLarge => write!(f, "generation descriptor exceeds size limit"),
            Self::InvalidDescriptor => write!(f, "generation descriptor is invalid"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported generation descriptor version {version}")
            }
            Self::InvalidField(field) => write!(f, "invalid generation field {field}"),
            Self::ArtifactTooLarge => write!(f, "generation artifact exceeds size limit"),
            Self::DigestMismatch => write!(f, "generation artifact digest mismatch"),
            Self::InvalidSignatureEncoding => write!(f, "generation signature encoding is invalid"),
            Self::InvalidSignature => write!(f, "generation signature verification failed"),
        }
    }
}
impl std::error::Error for IntentError {}
impl From<std::io::Error> for IntentError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl PqcGenerationIntent {
    pub fn signer_key_id(public_key: &[u8]) -> String {
        format!("core-gen-{:x}", Sha256::digest(public_key))
    }

    fn signing_message(&self) -> Result<Vec<u8>, IntentError> {
        if self.version != 2 {
            return Err(IntentError::UnsupportedVersion(self.version));
        }
        if self.signature_algorithm != "ml-dsa-65-v1" {
            return Err(IntentError::InvalidField("signature_algorithm"));
        }
        if !token(&self.generation_id) || !token(&self.signer_key_id) {
            return Err(IntentError::InvalidField("generation_id or signer_key_id"));
        }
        if self.rollback_index == 0 {
            return Err(IntentError::InvalidField("rollback_index"));
        }
        let artifact = read_checked_artifact(&self.artifact_path, &self.artifact_sha256)?;
        let mut message = b"OZMAOS-CORE-GENERATION\0v2\0".to_vec();
        message.push(2); // Shared Ozma signing profile suite byte: ML-DSA-65.
        message.extend_from_slice(&(self.signer_key_id.len() as u32).to_be_bytes());
        message.extend_from_slice(self.signer_key_id.as_bytes());
        message.extend_from_slice(&(ML_DSA_65_PROFILE_ID.len() as u32).to_be_bytes());
        message.extend_from_slice(ML_DSA_65_PROFILE_ID.as_bytes());
        message.extend_from_slice(&self.version.to_be_bytes());
        message.extend_from_slice(&(self.generation_id.len() as u32).to_be_bytes());
        message.extend_from_slice(self.generation_id.as_bytes());
        message.extend_from_slice(&self.rollback_index.to_be_bytes());
        message.extend_from_slice(&Sha256::digest(&artifact));
        Ok(message)
    }

    pub fn sign_with_seed(&mut self, seed: &[u8; 32]) -> Result<Vec<u8>, IntentError> {
        let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)
            .map_err(|_| IntentError::InvalidSignature)?;
        self.signer_key_id = Self::signer_key_id(key.public_key().as_ref());
        let mut signature = vec![0u8; ML_DSA_65_SIGNATURE_BYTES];
        key.sign(&self.signing_message()?, &mut signature)
            .map_err(|_| IntentError::InvalidSignature)?;
        self.signature_hex = encode_hex(&signature);
        Ok(key.public_key().as_ref().to_vec())
    }

    pub fn verify_with_pinned_key(
        &self,
        public_key: &[u8],
    ) -> Result<ValidationReport, IntentError> {
        if public_key.len() != ML_DSA_65_PUBLIC_KEY_BYTES
            || self.signature_hex.len() != ML_DSA_65_SIGNATURE_BYTES * 2
            || !self.signature_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(IntentError::InvalidSignatureEncoding);
        }
        if self.signer_key_id != Self::signer_key_id(public_key) {
            return Err(IntentError::InvalidSignature);
        }
        let message = self.signing_message()?;
        let signature = decode_hex(&self.signature_hex)?;
        UnparsedPublicKey::new(&ML_DSA_65, public_key)
            .verify(&message, &signature)
            .map_err(|_| IntentError::InvalidSignature)?;
        let bytes = fs::metadata(&self.artifact_path)?.len();
        let digest = format!("{:x}", Sha256::digest(&message));
        Ok(ValidationReport {
            valid: true,
            digest,
            bytes,
        })
    }

    pub fn write_to_path(&self, path: impl AsRef<Path>) -> Result<(), IntentError> {
        let bytes = serde_json::to_vec(self).map_err(|_| IntentError::InvalidDescriptor)?;
        if bytes.len() > MAX_DESCRIPTOR_BYTES {
            return Err(IntentError::TooLarge);
        }
        fs::write(path, bytes)?;
        Ok(())
    }

    pub fn read_from_path(path: impl AsRef<Path>) -> Result<Self, IntentError> {
        let metadata = fs::metadata(path.as_ref())?;
        if metadata.len() > MAX_DESCRIPTOR_BYTES as u64 {
            return Err(IntentError::TooLarge);
        }
        serde_json::from_slice(&fs::read(path)?).map_err(|_| IntentError::InvalidDescriptor)
    }
}

fn read_checked_artifact(path: &str, expected_digest: &str) -> Result<Vec<u8>, IntentError> {
    if path.is_empty() || path.len() > 4096 {
        return Err(IntentError::InvalidField("artifact_path"));
    }
    if expected_digest.len() != 64 || !expected_digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(IntentError::InvalidField("artifact_sha256"));
    }
    let metadata = fs::metadata(path)?;
    if metadata.len() > MAX_ARTIFACT_BYTES {
        return Err(IntentError::ArtifactTooLarge);
    }
    let bytes = fs::read(path)?;
    if bytes.len() as u64 != metadata.len() {
        return Err(IntentError::Io(std::io::Error::other(
            "artifact changed while reading",
        )));
    }
    if !format!("{:x}", Sha256::digest(&bytes)).eq_ignore_ascii_case(expected_digest) {
        return Err(IntentError::DigestMismatch);
    }
    Ok(bytes)
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_hex(value: &str) -> Result<Vec<u8>, IntentError> {
    if !value.len().is_multiple_of(2) {
        return Err(IntentError::InvalidSignatureEncoding);
    }
    (0..value.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&value[i..i + 2], 16)
                .map_err(|_| IntentError::InvalidSignatureEncoding)
        })
        .collect()
}

fn token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_file(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let id = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("ozma-generation-{id}-{name}"));
        fs::write(&path, bytes).unwrap();
        path
    }

    #[derive(Deserialize)]
    struct CoreGenerationA6Vector {
        format: u32,
        signing_domain: String,
        profile: String,
        algorithm: String,
        registry_id: String,
        suite_byte: u8,
        artifact_hex: String,
        artifact_sha256: String,
        public_key_hex: String,
        intent: serde_json::Value,
        expected_signed_message_sha256: String,
    }

    #[derive(Deserialize)]
    struct HistoricalCoreGenerationIntent {
        version: u32,
        signature_algorithm: String,
        signer_key_id: String,
        generation_id: String,
        artifact_sha256: String,
        signature_hex: String,
    }

    #[test]
    fn shared_ml_dsa_core_generation_a6_vector_is_preserved_as_historical_evidence() {
        let vector: CoreGenerationA6Vector = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/core-generation-ml-dsa-65-v2.json"
        ))
        .unwrap();
        assert_eq!(vector.format, 1);
        assert_eq!(vector.signing_domain, "core-generation");
        assert_eq!(vector.profile, ML_DSA_65_PROFILE_ID);
        assert_eq!(vector.algorithm, "ml-dsa-65-v1");
        assert_eq!(vector.registry_id, "ml-dsa-65");
        assert_eq!(vector.suite_byte, 2);

        let artifact = decode_hex(&vector.artifact_hex).unwrap();
        assert_eq!(
            format!("{:x}", Sha256::digest(&artifact)),
            vector.artifact_sha256
        );
        assert_eq!(vector.intent["artifact_sha256"], vector.artifact_sha256);
        assert_eq!(vector.intent["signature_algorithm"], vector.algorithm);
        assert!(vector.intent.get("rollback_index").is_none());
        assert!(serde_json::from_value::<PqcGenerationIntent>(vector.intent.clone()).is_err());
        let intent: HistoricalCoreGenerationIntent = serde_json::from_value(vector.intent).unwrap();
        let path = temp_file("a6-vector", &artifact);
        let public_key = decode_hex(&vector.public_key_hex).unwrap();
        assert_eq!(intent.version, 2);
        assert_eq!(intent.signature_algorithm, vector.algorithm);
        assert_eq!(
            intent.signer_key_id,
            PqcGenerationIntent::signer_key_id(&public_key)
        );
        let message = historical_core_generation_message(&intent, &artifact);
        assert_eq!(
            format!("{:x}", Sha256::digest(&message)),
            vector.expected_signed_message_sha256
        );
        let signature = decode_hex(&intent.signature_hex).unwrap();
        UnparsedPublicKey::new(&ML_DSA_65, &public_key)
            .verify(&message, &signature)
            .unwrap();
        let domain = b"OZMAOS-CORE-GENERATION\0v2\0";
        assert!(message.starts_with(domain));
        let mut wrong_domain_message = b"OZMAOS-TRIAL-OUTCOME\0v2\0".to_vec();
        wrong_domain_message.extend_from_slice(&message[domain.len()..]);
        assert!(UnparsedPublicKey::new(&ML_DSA_65, &public_key)
            .verify(&wrong_domain_message, &signature)
            .is_err());
        let mut publisher_domain_message = b"OZMAOS-PORTABLE-APP-MANIFEST\0v3\0".to_vec();
        publisher_domain_message.extend_from_slice(&message[domain.len()..]);
        assert!(UnparsedPublicKey::new(&ML_DSA_65, &public_key)
            .verify(&publisher_domain_message, &signature)
            .is_err());
        fs::remove_file(path).unwrap();
    }

    fn historical_core_generation_message(
        intent: &HistoricalCoreGenerationIntent,
        artifact: &[u8],
    ) -> Vec<u8> {
        assert_eq!(
            format!("{:x}", Sha256::digest(artifact)),
            intent.artifact_sha256
        );
        let mut message = b"OZMAOS-CORE-GENERATION\0v2\0".to_vec();
        message.push(2);
        message.extend_from_slice(&(intent.signer_key_id.len() as u32).to_be_bytes());
        message.extend_from_slice(intent.signer_key_id.as_bytes());
        message.extend_from_slice(&(ML_DSA_65_PROFILE_ID.len() as u32).to_be_bytes());
        message.extend_from_slice(ML_DSA_65_PROFILE_ID.as_bytes());
        message.extend_from_slice(&intent.version.to_be_bytes());
        message.extend_from_slice(&(intent.generation_id.len() as u32).to_be_bytes());
        message.extend_from_slice(intent.generation_id.as_bytes());
        message.extend_from_slice(&Sha256::digest(artifact));
        message
    }

    #[test]
    fn legacy_ed25519_generation_json_is_not_a_runtime_envelope() {
        let legacy = serde_json::json!({
            "version": 1,
            "generation_id": "trial-1",
            "artifact_path": "legacy.efi",
            "artifact_sha256": "0".repeat(64),
            "signature_hex": "0".repeat(128),
        });
        assert!(serde_json::from_value::<GenerationEnvelope>(legacy).is_err());
    }

    #[test]
    fn version_two_generation_uses_ml_dsa_65_and_binds_algorithm_and_key_id() {
        let artifact = temp_file("pqc-artifact", b"provisional image bytes");
        let seed = [0x35; 32];
        let mut intent = PqcGenerationIntent {
            version: 2,
            signature_algorithm: "ml-dsa-65-v1".into(),
            signer_key_id: String::new(),
            generation_id: "pqc-trial-1".into(),
            rollback_index: 1,
            artifact_path: artifact.display().to_string(),
            artifact_sha256: format!("{:x}", Sha256::digest(b"provisional image bytes")),
            signature_hex: String::new(),
        };
        let public_key = intent.sign_with_seed(&seed).unwrap();
        assert_eq!(public_key.len(), ML_DSA_65_PUBLIC_KEY_BYTES);
        assert_eq!(intent.signature_hex.len(), ML_DSA_65_SIGNATURE_BYTES * 2);
        assert!(intent.verify_with_pinned_key(&public_key).unwrap().valid);

        intent.rollback_index += 1;
        assert!(matches!(
            intent.verify_with_pinned_key(&public_key),
            Err(IntentError::InvalidSignature)
        ));
        intent.rollback_index -= 1;
        let mut zero_index = intent.clone();
        zero_index.rollback_index = 0;
        assert!(matches!(
            zero_index.sign_with_seed(&seed),
            Err(IntentError::InvalidField("rollback_index"))
        ));

        let wrong_key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[0x36; 32]).unwrap();
        assert!(matches!(
            intent.verify_with_pinned_key(wrong_key.public_key().as_ref()),
            Err(IntentError::InvalidSignature)
        ));

        let saved_id = intent.signer_key_id.clone();
        intent.signer_key_id = "wrong-key-id".into();
        assert!(matches!(
            intent.verify_with_pinned_key(&public_key),
            Err(IntentError::InvalidSignature)
        ));
        intent.signer_key_id = saved_id;
        intent.signature_algorithm = "ed25519".into();
        assert!(matches!(
            intent.verify_with_pinned_key(&public_key),
            Err(IntentError::InvalidField("signature_algorithm"))
        ));
        fs::remove_file(artifact).unwrap();
    }

    #[test]
    fn rejects_digest_mismatch_and_unknown_json_fields() {
        let artifact = temp_file("bad-artifact", b"x");
        let seed = [0x28; 32];
        let public = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed).unwrap();
        let intent = PqcGenerationIntent {
            version: 2,
            signature_algorithm: "ml-dsa-65-v1".into(),
            signer_key_id: PqcGenerationIntent::signer_key_id(public.public_key().as_ref()),
            generation_id: "g1".into(),
            rollback_index: 1,
            artifact_path: artifact.display().to_string(),
            artifact_sha256: "0".repeat(64),
            signature_hex: "0".repeat(ML_DSA_65_SIGNATURE_BYTES * 2),
        };
        assert!(matches!(
            intent.verify_with_pinned_key(public.public_key().as_ref()),
            Err(IntentError::DigestMismatch)
        ));
        let mut unknown = serde_json::to_value(&intent).unwrap();
        unknown["boot_now"] = serde_json::json!(true);
        let path = temp_file("descriptor", &serde_json::to_vec(&unknown).unwrap());
        assert!(matches!(
            PqcGenerationIntent::read_from_path(&path),
            Err(IntentError::InvalidDescriptor)
        ));
        fs::remove_file(artifact).unwrap();
        fs::remove_file(path).unwrap();
    }
}
