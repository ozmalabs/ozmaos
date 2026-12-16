//! Bounded validation for a staged Core generation intent.
//!
//! This module verifies an artifact digest and an Ed25519 signature over a
//! canonical, domain-separated generation statement using a caller-pinned key.
//! Key authorization/rotation, measured boot, actual slot selection, and
//! trustworthy trial-health appraisal remain platform-verifier/bootloader
//! responsibilities. The separate update transaction models signed outcome
//! metadata but does not establish those platform guarantees.

use aws_lc_rs::signature::{
    KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
};
use ed25519_dalek::{Signature, VerifyingKey};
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
/// signature profile. Version 1 `GenerationIntent` remains readable for the
/// explicitly legacy Ed25519 path.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PqcGenerationIntent {
    pub version: u32,
    pub signature_algorithm: String,
    pub signer_key_id: String,
    pub generation_id: String,
    pub artifact_path: String,
    pub artifact_sha256: String,
    pub signature_hex: String,
}

/// Persisted generation envelope accepted by the A/B journal. Legacy JSON
/// omits the optional v2 fields and therefore keeps its existing wire shape.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationEnvelope {
    pub version: u32,
    pub generation_id: String,
    pub artifact_path: String,
    pub artifact_sha256: String,
    pub signature_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenerationTrustKey {
    Ed25519([u8; 32]),
    MlDsa65(Vec<u8>),
}

impl GenerationTrustKey {
    pub fn verify(&self, envelope: &GenerationEnvelope) -> Result<ValidationReport, IntentError> {
        match (self, envelope.signature_algorithm.as_deref()) {
            (Self::Ed25519(key), None) if envelope.signer_key_id.is_none() => {
                envelope.as_legacy().verify_with_pinned_key(key)
            }
            (Self::MlDsa65(key), Some("ml-dsa-65-v1")) => {
                envelope.as_pqc().verify_with_pinned_key(key)
            }
            _ => Err(IntentError::InvalidSignature),
        }
    }
}

impl GenerationEnvelope {
    fn as_legacy(&self) -> GenerationIntent {
        GenerationIntent {
            version: self.version,
            generation_id: self.generation_id.clone(),
            artifact_path: self.artifact_path.clone(),
            artifact_sha256: self.artifact_sha256.clone(),
            signature_hex: self.signature_hex.clone(),
        }
    }

    fn as_pqc(&self) -> PqcGenerationIntent {
        PqcGenerationIntent {
            version: self.version,
            signature_algorithm: self.signature_algorithm.clone().unwrap_or_default(),
            signer_key_id: self.signer_key_id.clone().unwrap_or_default(),
            generation_id: self.generation_id.clone(),
            artifact_path: self.artifact_path.clone(),
            artifact_sha256: self.artifact_sha256.clone(),
            signature_hex: self.signature_hex.clone(),
        }
    }
}

impl From<GenerationIntent> for GenerationEnvelope {
    fn from(value: GenerationIntent) -> Self {
        Self {
            version: value.version,
            generation_id: value.generation_id,
            artifact_path: value.artifact_path,
            artifact_sha256: value.artifact_sha256,
            signature_hex: value.signature_hex,
            signature_algorithm: None,
            signer_key_id: None,
        }
    }
}

impl From<PqcGenerationIntent> for GenerationEnvelope {
    fn from(value: PqcGenerationIntent) -> Self {
        Self {
            version: value.version,
            generation_id: value.generation_id,
            artifact_path: value.artifact_path,
            artifact_sha256: value.artifact_sha256,
            signature_hex: value.signature_hex,
            signature_algorithm: Some(value.signature_algorithm),
            signer_key_id: Some(value.signer_key_id),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationIntent {
    pub version: u32,
    pub generation_id: String,
    pub artifact_path: String,
    pub artifact_sha256: String,
    pub signature_hex: String,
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

impl GenerationIntent {
    /// Produce the canonical domain-separated statement authenticated by the
    /// descriptor signature. The artifact is bounded and hash-checked first.
    pub fn signing_message(&self) -> Result<Vec<u8>, IntentError> {
        let metadata = fs::metadata(&self.artifact_path)?;
        if metadata.len() > MAX_ARTIFACT_BYTES {
            return Err(IntentError::ArtifactTooLarge);
        }
        let artifact = fs::read(&self.artifact_path)?;
        if artifact.len() as u64 != metadata.len() {
            return Err(IntentError::Io(std::io::Error::other(
                "artifact changed while reading",
            )));
        }
        let digest = format!("{:x}", Sha256::digest(&artifact));
        if !digest.eq_ignore_ascii_case(&self.artifact_sha256) {
            return Err(IntentError::DigestMismatch);
        }
        if !token(&self.generation_id) {
            return Err(IntentError::InvalidField("generation_id"));
        }
        let mut message = b"OZMAOS-CORE-GENERATION\0v1\0".to_vec();
        message.extend_from_slice(&self.version.to_be_bytes());
        message.extend_from_slice(&(self.generation_id.len() as u32).to_be_bytes());
        message.extend_from_slice(self.generation_id.as_bytes());
        message.extend_from_slice(&Sha256::digest(&artifact));
        Ok(message)
    }

    pub fn sign_with_key(&mut self, key: &ed25519_dalek::SigningKey) -> Result<(), IntentError> {
        use ed25519_dalek::Signer;
        let signature = key.sign(&self.signing_message()?);
        self.signature_hex = signature
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Ok(())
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
        let bytes = fs::read(path)?;
        if bytes.len() > MAX_DESCRIPTOR_BYTES {
            return Err(IntentError::TooLarge);
        }
        serde_json::from_slice(&bytes).map_err(|_| IntentError::InvalidDescriptor)
    }

    pub fn validate(&self) -> Result<ValidationReport, IntentError> {
        if self.version != 1 {
            return Err(IntentError::UnsupportedVersion(self.version));
        }
        if !token(&self.generation_id) {
            return Err(IntentError::InvalidField("generation_id"));
        }
        if self.artifact_path.is_empty() || self.artifact_path.len() > 4096 {
            return Err(IntentError::InvalidField("artifact_path"));
        }
        if self.signature_hex.len() != 128
            || !self.signature_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(IntentError::InvalidSignatureEncoding);
        }
        if self.artifact_sha256.len() != 64
            || !self.artifact_sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(IntentError::InvalidField("artifact_sha256"));
        }
        let metadata = fs::metadata(&self.artifact_path)?;
        if metadata.len() > MAX_ARTIFACT_BYTES {
            return Err(IntentError::ArtifactTooLarge);
        }
        let bytes = fs::read(&self.artifact_path)?;
        if bytes.len() as u64 != metadata.len() {
            return Err(IntentError::Io(std::io::Error::other(
                "artifact changed while reading",
            )));
        }
        let actual = format!("{:x}", Sha256::digest(&bytes));
        if !actual.eq_ignore_ascii_case(&self.artifact_sha256) {
            return Err(IntentError::DigestMismatch);
        }
        let mut hasher = Sha256::new();
        hasher.update(self.version.to_be_bytes());
        hasher.update(self.generation_id.as_bytes());
        hasher.update(actual.as_bytes());
        hasher.update(self.signature_hex.as_bytes());
        let digest = format!("{:x}", hasher.finalize());
        Ok(ValidationReport {
            valid: true,
            digest,
            bytes: metadata.len(),
        })
    }

    /// Verify using a public key already authorized by the caller's local
    /// trust policy. This only authenticates the generation statement; callers
    /// must still enforce signer policy and boot/update transition rules.
    pub fn verify_with_pinned_key(
        &self,
        public_key: &[u8; 32],
    ) -> Result<ValidationReport, IntentError> {
        let report = self.validate()?;
        let key =
            VerifyingKey::from_bytes(public_key).map_err(|_| IntentError::InvalidSignature)?;
        let signature_bytes = decode_hex_64(&self.signature_hex)?;
        let signature = Signature::from_bytes(&signature_bytes);
        key.verify_strict(&self.signing_message()?, &signature)
            .map_err(|_| IntentError::InvalidSignature)?;
        Ok(report)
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

fn decode_hex_64(value: &str) -> Result<[u8; 64], IntentError> {
    if value.len() != 128 {
        return Err(IntentError::InvalidSignatureEncoding);
    }
    let mut out = [0u8; 64];
    for (i, byte) in out.iter_mut().enumerate() {
        let pair = &value[i * 2..i * 2 + 2];
        *byte = u8::from_str_radix(pair, 16).map_err(|_| IntentError::InvalidSignatureEncoding)?;
    }
    Ok(out)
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
    use ed25519_dalek::SigningKey;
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
        intent: PqcGenerationIntent,
        expected_signed_message_sha256: String,
    }

    #[test]
    fn shared_ml_dsa_core_generation_a6_vector_verifies_and_is_domain_separated() {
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
        assert_eq!(vector.intent.artifact_sha256, vector.artifact_sha256);
        assert_eq!(vector.intent.signature_algorithm, vector.algorithm);
        let path = temp_file("a6-vector", &artifact);
        let mut intent = vector.intent;
        intent.artifact_path = path.display().to_string();
        let public_key = decode_hex(&vector.public_key_hex).unwrap();
        let report = intent.verify_with_pinned_key(&public_key).unwrap();
        assert_eq!(report.digest, vector.expected_signed_message_sha256);

        let mut tampered = intent.clone();
        tampered.generation_id.push_str("-tampered");
        assert!(matches!(
            tampered.verify_with_pinned_key(&public_key),
            Err(IntentError::InvalidSignature)
        ));

        let message = intent.signing_message().unwrap();
        let domain = b"OZMAOS-CORE-GENERATION\0v2\0";
        assert!(message.starts_with(domain));
        let mut wrong_domain_message = b"OZMAOS-TRIAL-OUTCOME\0v2\0".to_vec();
        wrong_domain_message.extend_from_slice(&message[domain.len()..]);
        let signature = decode_hex(&intent.signature_hex).unwrap();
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

    #[test]
    fn verifies_digest_and_signature_with_pinned_key() {
        let artifact = temp_file("artifact", b"fake image bytes");
        let hash = format!("{:x}", Sha256::digest(b"fake image bytes"));
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let mut intent = GenerationIntent {
            version: 1,
            generation_id: "trial-1".into(),
            artifact_path: artifact.display().to_string(),
            artifact_sha256: hash,
            signature_hex: String::new(),
        };
        intent.sign_with_key(&signing_key).unwrap();
        let report = intent
            .verify_with_pinned_key(signing_key.verifying_key().as_bytes())
            .unwrap();
        assert!(report.valid);
        assert_eq!(report.bytes, 16);
        let wrong_key = SigningKey::from_bytes(&[8u8; 32]);
        assert!(matches!(
            intent.verify_with_pinned_key(wrong_key.verifying_key().as_bytes()),
            Err(IntentError::InvalidSignature)
        ));
        fs::remove_file(artifact).unwrap();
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
            artifact_path: artifact.display().to_string(),
            artifact_sha256: format!("{:x}", Sha256::digest(b"provisional image bytes")),
            signature_hex: String::new(),
        };
        let public_key = intent.sign_with_seed(&seed).unwrap();
        assert_eq!(public_key.len(), ML_DSA_65_PUBLIC_KEY_BYTES);
        assert_eq!(intent.signature_hex.len(), ML_DSA_65_SIGNATURE_BYTES * 2);
        assert!(intent.verify_with_pinned_key(&public_key).unwrap().valid);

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
        let intent = GenerationIntent {
            version: 1,
            generation_id: "g1".into(),
            artifact_path: artifact.display().to_string(),
            artifact_sha256: "0".repeat(64),
            signature_hex: "0".repeat(128),
        };
        assert!(matches!(
            intent.validate(),
            Err(IntentError::DigestMismatch)
        ));
        let path = temp_file("descriptor", br#"{"version":1,"generation_id":"g1","artifact_path":"x","artifact_sha256":"0000000000000000000000000000000000000000000000000000000000000000","signature_hex":"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000","boot_now":true}"#);
        assert!(matches!(
            GenerationIntent::read_from_path(&path),
            Err(IntentError::InvalidDescriptor)
        ));
        fs::remove_file(artifact).unwrap();
        fs::remove_file(path).unwrap();
    }
}
