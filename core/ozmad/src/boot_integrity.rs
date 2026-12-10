//! Test-oriented signed boot-evidence binding and freshness checks.
//!
//! This verifies that a caller-pinned key signed bounded evidence for the
//! requested boot/generation/Control revision and that its timestamps are
//! fresh. It does not establish that the evidence came from firmware, a TPM,
//! measured boot, an independent verifier, or an authoritative Control source.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootEvidence {
    pub version: u32,
    pub subject_id: String,
    pub boot_id: String,
    pub authenticated_session_id: String,
    pub device_id: String,
    pub observed_at_ms: u64,
    pub valid_until_ms: u64,
    pub revocation_checked_at_ms: u64,
    pub revocation_current: bool,
    pub generation_id: String,
    pub artifact_sha256: String,
    pub measurement_digest: String,
    pub mode: BootMode,
    pub control_revision: String,
    pub transition_receipt_id: String,
    pub signature_hex: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootMode {
    Protected,
    Flexible,
    Development,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppraisalRequest {
    pub now_ms: u64,
    pub max_observation_age_ms: u64,
    pub max_revocation_age_ms: u64,
    pub subject_id: String,
    pub boot_id: String,
    pub authenticated_session_id: String,
    pub device_id: String,
    pub generation_id: String,
    pub artifact_sha256: String,
    pub measurement_digest: String,
    pub control_revision: String,
    pub transition_receipt_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppraisedBoot {
    subject_id: String,
    boot_id: String,
    authenticated_session_id: String,
    device_id: String,
    generation_id: String,
    artifact_sha256: String,
    measurement_digest: String,
    mode: BootMode,
    observed_at_ms: u64,
    control_revision: String,
    transition_receipt_id: String,
    appraised_at_ms: u64,
    valid_until_ms: u64,
    revocation_checked_at_ms: u64,
    revocation_current: bool,
}

impl AppraisedBoot {
    pub fn subject_id(&self) -> &str {
        &self.subject_id
    }
    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }
    pub fn authenticated_session_id(&self) -> &str {
        &self.authenticated_session_id
    }
    pub fn device_id(&self) -> &str {
        &self.device_id
    }
    pub fn generation_id(&self) -> &str {
        &self.generation_id
    }
    pub fn artifact_sha256(&self) -> &str {
        &self.artifact_sha256
    }
    pub fn measurement_digest(&self) -> &str {
        &self.measurement_digest
    }
    pub fn mode(&self) -> BootMode {
        self.mode
    }
    pub fn observed_at_ms(&self) -> u64 {
        self.observed_at_ms
    }
    pub fn control_revision(&self) -> &str {
        &self.control_revision
    }
    pub fn transition_receipt_id(&self) -> &str {
        &self.transition_receipt_id
    }
    pub fn appraised_at_ms(&self) -> u64 {
        self.appraised_at_ms
    }
    pub fn valid_until_ms(&self) -> u64 {
        self.valid_until_ms
    }
    pub fn revocation_checked_at_ms(&self) -> u64 {
        self.revocation_checked_at_ms
    }
    pub fn revocation_current(&self) -> bool {
        self.revocation_current
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppraisalError {
    InvalidEvidence,
    InvalidSignature,
    StaleEvidence,
    StaleRevocation,
    Revoked,
    BindingMismatch(&'static str),
}

impl std::fmt::Display for AppraisalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidEvidence => write!(f, "boot evidence is invalid"),
            Self::InvalidSignature => write!(f, "boot evidence signature is invalid"),
            Self::StaleEvidence => write!(f, "boot evidence is stale or not yet valid"),
            Self::StaleRevocation => write!(f, "boot evidence revocation observation is stale"),
            Self::Revoked => write!(f, "boot generation is revoked"),
            Self::BindingMismatch(field) => {
                write!(f, "boot evidence {field} does not match request")
            }
        }
    }
}
impl std::error::Error for AppraisalError {}

impl BootEvidence {
    pub fn signing_message(&self) -> Result<Vec<u8>, AppraisalError> {
        if self.version != 1
            || !token(&self.subject_id)
            || !token(&self.boot_id)
            || !token(&self.authenticated_session_id)
            || !token(&self.device_id)
            || !token(&self.generation_id)
            || !token(&self.control_revision)
            || !token(&self.transition_receipt_id)
            || !digest(&self.artifact_sha256)
            || !digest(&self.measurement_digest)
            || self.observed_at_ms == 0
            || self.valid_until_ms <= self.observed_at_ms
            || self.revocation_checked_at_ms > self.observed_at_ms
        {
            return Err(AppraisalError::InvalidEvidence);
        }
        let mut out = b"OZMAOS-BOOT-EVIDENCE\0v1\0".to_vec();
        for field in [
            self.subject_id.as_bytes(),
            self.boot_id.as_bytes(),
            self.authenticated_session_id.as_bytes(),
            self.device_id.as_bytes(),
            self.generation_id.as_bytes(),
            self.artifact_sha256.to_ascii_lowercase().as_bytes(),
            self.measurement_digest.to_ascii_lowercase().as_bytes(),
            self.control_revision.as_bytes(),
            self.transition_receipt_id.as_bytes(),
        ] {
            out.extend_from_slice(&(field.len() as u32).to_be_bytes());
            out.extend_from_slice(field);
        }
        out.extend_from_slice(&self.observed_at_ms.to_be_bytes());
        out.extend_from_slice(&self.valid_until_ms.to_be_bytes());
        out.extend_from_slice(&self.revocation_checked_at_ms.to_be_bytes());
        out.push(u8::from(self.revocation_current));
        out.push(match self.mode {
            BootMode::Protected => 1,
            BootMode::Flexible => 2,
            BootMode::Development => 3,
            BootMode::Unknown => 4,
        });
        Ok(out)
    }

    pub fn appraise(
        &self,
        verifier_key: &[u8; 32],
        request: &AppraisalRequest,
    ) -> Result<AppraisedBoot, AppraisalError> {
        let message = self.signing_message()?;
        let key =
            VerifyingKey::from_bytes(verifier_key).map_err(|_| AppraisalError::InvalidSignature)?;
        let signature_bytes = decode_signature(&self.signature_hex)?;
        key.verify_strict(&message, &Signature::from_bytes(&signature_bytes))
            .map_err(|_| AppraisalError::InvalidSignature)?;
        if self.subject_id != request.subject_id {
            return Err(AppraisalError::BindingMismatch("subject"));
        }
        if self.boot_id != request.boot_id {
            return Err(AppraisalError::BindingMismatch("boot incarnation"));
        }
        if self.authenticated_session_id != request.authenticated_session_id {
            return Err(AppraisalError::BindingMismatch("authenticated session"));
        }
        if self.device_id != request.device_id {
            return Err(AppraisalError::BindingMismatch("device"));
        }
        if self.generation_id != request.generation_id
            || !self
                .artifact_sha256
                .eq_ignore_ascii_case(&request.artifact_sha256)
            || !self
                .measurement_digest
                .eq_ignore_ascii_case(&request.measurement_digest)
        {
            return Err(AppraisalError::BindingMismatch("active generation"));
        }
        if self.control_revision != request.control_revision {
            return Err(AppraisalError::BindingMismatch("Control revision"));
        }
        if self.transition_receipt_id != request.transition_receipt_id {
            return Err(AppraisalError::BindingMismatch("transition receipt"));
        }
        if request.now_ms < self.observed_at_ms
            || request.now_ms > self.valid_until_ms
            || request.now_ms.saturating_sub(self.observed_at_ms) > request.max_observation_age_ms
        {
            return Err(AppraisalError::StaleEvidence);
        }
        if !self.revocation_current {
            return Err(AppraisalError::Revoked);
        }
        if request.now_ms.saturating_sub(self.revocation_checked_at_ms)
            > request.max_revocation_age_ms
        {
            return Err(AppraisalError::StaleRevocation);
        }
        if self.mode == BootMode::Unknown {
            return Err(AppraisalError::BindingMismatch("mode"));
        }
        Ok(AppraisedBoot {
            subject_id: self.subject_id.clone(),
            boot_id: self.boot_id.clone(),
            authenticated_session_id: self.authenticated_session_id.clone(),
            device_id: self.device_id.clone(),
            generation_id: self.generation_id.clone(),
            artifact_sha256: self.artifact_sha256.to_ascii_lowercase(),
            measurement_digest: self.measurement_digest.to_ascii_lowercase(),
            mode: self.mode,
            observed_at_ms: self.observed_at_ms,
            control_revision: self.control_revision.clone(),
            transition_receipt_id: self.transition_receipt_id.clone(),
            appraised_at_ms: request.now_ms,
            valid_until_ms: self.valid_until_ms,
            revocation_checked_at_ms: self.revocation_checked_at_ms,
            revocation_current: self.revocation_current,
        })
    }
}

fn token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn decode_signature(value: &str) -> Result<[u8; 64], AppraisalError> {
    if value.len() != 128 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppraisalError::InvalidSignature);
    }
    let mut out = [0; 64];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| AppraisalError::InvalidSignature)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn fixture() -> (BootEvidence, SigningKey, AppraisalRequest) {
        let key = SigningKey::from_bytes(&[19; 32]);
        let mut evidence = BootEvidence {
            version: 1,
            subject_id: "node-1".into(),
            boot_id: "boot-7".into(),
            authenticated_session_id: "session-1".into(),
            device_id: "device-1".into(),
            observed_at_ms: 10_000,
            valid_until_ms: 20_000,
            revocation_checked_at_ms: 9_500,
            revocation_current: true,
            generation_id: "gen-A".into(),
            artifact_sha256: "a".repeat(64),
            measurement_digest: "b".repeat(64),
            mode: BootMode::Protected,
            control_revision: "control-3".into(),
            transition_receipt_id: "transition-8".into(),
            signature_hex: String::new(),
        };
        evidence.signature_hex = key
            .sign(&evidence.signing_message().unwrap())
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let request = AppraisalRequest {
            now_ms: 11_000,
            max_observation_age_ms: 5_000,
            max_revocation_age_ms: 3_000,
            subject_id: "node-1".into(),
            boot_id: "boot-7".into(),
            authenticated_session_id: "session-1".into(),
            device_id: "device-1".into(),
            generation_id: "gen-A".into(),
            artifact_sha256: "a".repeat(64),
            measurement_digest: "b".repeat(64),
            control_revision: "control-3".into(),
            transition_receipt_id: "transition-8".into(),
        };
        (evidence, key, request)
    }

    #[test]
    fn test_signed_fixture_appraises_bound_fresh_active_generation() {
        let (evidence, key, request) = fixture();
        let appraisal = evidence
            .appraise(key.verifying_key().as_bytes(), &request)
            .unwrap();
        assert_eq!(appraisal.generation_id(), "gen-A");
        assert_eq!(appraisal.control_revision(), "control-3");
        assert_eq!(appraisal.appraised_at_ms(), 11_000);
    }

    #[test]
    fn rejects_wrong_signer_stale_revocation_revoked_and_binding_mismatch() {
        let (evidence, key, request) = fixture();
        let wrong = SigningKey::from_bytes(&[20; 32]);
        assert_eq!(
            evidence.appraise(wrong.verifying_key().as_bytes(), &request),
            Err(AppraisalError::InvalidSignature)
        );

        let mut stale = request.clone();
        stale.now_ms = 15_000;
        stale.max_revocation_age_ms = 100;
        assert_eq!(
            evidence.appraise(key.verifying_key().as_bytes(), &stale),
            Err(AppraisalError::StaleRevocation)
        );

        let mut wrong_gen = request.clone();
        wrong_gen.generation_id = "gen-trial".into();
        assert_eq!(
            evidence.appraise(key.verifying_key().as_bytes(), &wrong_gen),
            Err(AppraisalError::BindingMismatch("active generation"))
        );

        let mut changed = evidence.clone();
        changed.revocation_current = false;
        changed.signature_hex = key
            .sign(&changed.signing_message().unwrap())
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            changed.appraise(key.verifying_key().as_bytes(), &request),
            Err(AppraisalError::Revoked)
        );

        let mut stale_evidence = request.clone();
        stale_evidence.now_ms = 20_001;
        assert_eq!(
            evidence.appraise(key.verifying_key().as_bytes(), &stale_evidence),
            Err(AppraisalError::StaleEvidence)
        );
    }
}
