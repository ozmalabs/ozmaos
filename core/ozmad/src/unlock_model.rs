//! Synthetic disk-unlock protocol model for task 1D.
//!
//! This module is deliberately not wired into `ozmad` runtime paths. It models
//! typed authorization decisions only: it contains no key bytes, cryptography,
//! hardware attestation, or production protector integration.

use crate::boot_integrity::{AppraisedBoot, BootMode};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BootProfile {
    #[serde(rename = "protected-approved")]
    ProtectedApproved,
    #[serde(rename = "development-mutable")]
    DevelopmentMutable,
    #[serde(rename = "unknown")]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnlockBinding {
    pub authenticated_session_id: String,
    pub device_id: String,
    pub generation_id: String,
    pub measurement_digest: String,
    pub volume_id: String,
    pub key_epoch: u64,
    pub policy_revision: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnlockRequest {
    pub challenge_id: String,
    pub binding: UnlockBinding,
    pub profile: BootProfile,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DenialReason {
    Replay,
    UnknownChallenge,
    ExpiredChallenge,
    BindingMismatch,
    ProfileMismatch,
    StalePolicy,
    RevokedGeneration,
    MutableBoot,
    UnknownBootProfile,
    ProtectorRejected,
    MissingAppraisal,
    AppraisalMismatch,
    StaleAppraisal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnlockDecision {
    Grant,
    Denied(DenialReason),
}

/// Bounded errors for the synthetic wire harness. Decode failures happen
/// before a challenge reaches the model and therefore have no authorization
/// or protector side effects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockWireError {
    TooLarge,
    InvalidJson,
    InvalidShape,
    ResponseTooLarge,
}

const MAX_UNLOCK_REQUEST_BYTES: usize = 8 * 1024;
const MAX_UNLOCK_RESPONSE_BYTES: usize = 1024;
const MAX_OUTSTANDING_CHALLENGES: usize = 1024;
const MAX_RECENT_CONSUMED_CHALLENGES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeIssueError {
    Capacity,
    IdentifierExhausted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UserVaultState {
    Locked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Challenge {
    binding: UnlockBinding,
    profile: BootProfile,
    expires_at: u64,
}

/// A fake local protector which returns only an abstract decision.
#[derive(Debug, Clone, Copy)]
pub struct FakeProtector {
    accepts_release: bool,
}

impl FakeProtector {
    pub fn accepting() -> Self {
        Self {
            accepts_release: true,
        }
    }

    pub fn rejecting() -> Self {
        Self {
            accepts_release: false,
        }
    }

    fn release(&self) -> Result<(), DenialReason> {
        if self.accepts_release {
            Ok(())
        } else {
            Err(DenialReason::ProtectorRejected)
        }
    }
}

/// Deterministic synthetic verifier/protector state. Time advances only when
/// `advance_to` is called; no wall clock or randomness is consulted.
#[derive(Debug)]
pub struct UnlockModel {
    now: u64,
    next_challenge: u64,
    challenge_ttl: u64,
    current_policy_revision: String,
    challenges: HashMap<String, Challenge>,
    consumed_challenges: HashSet<String>,
    consumed_order: VecDeque<String>,
    revoked_generations: HashSet<String>,
    protector: FakeProtector,
    protector_release_attempts: u64,
}

impl UnlockModel {
    pub fn new(current_policy_revision: impl Into<String>, protector: FakeProtector) -> Self {
        Self {
            now: 0,
            next_challenge: 1,
            challenge_ttl: 5,
            current_policy_revision: current_policy_revision.into(),
            challenges: HashMap::new(),
            consumed_challenges: HashSet::new(),
            consumed_order: VecDeque::new(),
            revoked_generations: HashSet::new(),
            protector,
            protector_release_attempts: 0,
        }
    }

    pub fn issue_challenge(
        &mut self,
        binding: UnlockBinding,
        profile: BootProfile,
    ) -> Result<String, ChallengeIssueError> {
        self.challenges
            .retain(|_, challenge| challenge.expires_at >= self.now);
        if self.challenges.len() >= MAX_OUTSTANDING_CHALLENGES {
            return Err(ChallengeIssueError::Capacity);
        }
        let id = format!("c{}", self.next_challenge);
        self.next_challenge = self
            .next_challenge
            .checked_add(1)
            .ok_or(ChallengeIssueError::IdentifierExhausted)?;
        self.challenges.insert(
            id.clone(),
            Challenge {
                binding,
                profile,
                expires_at: self.now.saturating_add(self.challenge_ttl),
            },
        );
        Ok(id)
    }

    pub fn advance_to(&mut self, logical_time: u64) {
        self.now = self.now.max(logical_time);
    }

    pub fn set_current_policy(&mut self, revision: impl Into<String>) {
        self.current_policy_revision = revision.into();
    }

    pub fn revoke_generation(&mut self, generation_id: impl Into<String>) {
        self.revoked_generations.insert(generation_id.into());
    }

    pub fn user_vault_state(&self) -> UserVaultState {
        UserVaultState::Locked
    }

    pub fn protector_release_attempts(&self) -> u64 {
        self.protector_release_attempts
    }

    pub fn submit(&mut self, request: &UnlockRequest) -> UnlockDecision {
        self.submit_internal(request, None)
    }

    /// Require a cryptographically verified test/local appraisal before the
    /// fake protector is consulted. All timestamps are supplied by this
    /// deterministic model caller; this method is not a runtime key path.
    pub fn submit_with_appraisal(
        &mut self,
        request: &UnlockRequest,
        appraisal: Option<&AppraisedBoot>,
        now_ms: u64,
        max_observation_age_ms: u64,
        max_revocation_age_ms: u64,
    ) -> UnlockDecision {
        self.submit_internal(
            request,
            Some((
                appraisal,
                now_ms,
                max_observation_age_ms,
                max_revocation_age_ms,
            )),
        )
    }

    /// Process a serialized request through the model's strict local protocol
    /// boundary. This is a test-only harness and is never called from PID1.
    pub fn submit_wire_with_appraisal(
        &mut self,
        request_bytes: &[u8],
        appraisal: Option<&AppraisedBoot>,
        now_ms: u64,
        max_observation_age_ms: u64,
        max_revocation_age_ms: u64,
    ) -> Result<Vec<u8>, UnlockWireError> {
        if request_bytes.len() > MAX_UNLOCK_REQUEST_BYTES {
            return Err(UnlockWireError::TooLarge);
        }
        let strict = serde_json::from_slice::<crate::broker::StrictJson>(request_bytes)
            .map_err(|_| UnlockWireError::InvalidJson)?;
        let request = serde_json::from_value::<UnlockRequest>(strict.0)
            .map_err(|_| UnlockWireError::InvalidShape)?;
        let decision = self.submit_with_appraisal(
            &request,
            appraisal,
            now_ms,
            max_observation_age_ms,
            max_revocation_age_ms,
        );
        let response = serde_json::to_vec(&decision).map_err(|_| UnlockWireError::InvalidShape)?;
        if response.len() > MAX_UNLOCK_RESPONSE_BYTES {
            return Err(UnlockWireError::ResponseTooLarge);
        }
        Ok(response)
    }

    fn submit_internal(
        &mut self,
        request: &UnlockRequest,
        appraisal_policy: Option<(Option<&AppraisedBoot>, u64, u64, u64)>,
    ) -> UnlockDecision {
        if self.consumed_challenges.contains(&request.challenge_id) {
            return UnlockDecision::Denied(DenialReason::Replay);
        }

        // A submitted challenge is single-use, including malformed, expired,
        // or otherwise denied submissions; it can never be retried/transferred.
        let Some(challenge) = self.challenges.remove(&request.challenge_id) else {
            return UnlockDecision::Denied(DenialReason::UnknownChallenge);
        };
        self.remember_consumed(&request.challenge_id);

        let denial = if self.now > challenge.expires_at {
            Some(DenialReason::ExpiredChallenge)
        } else if request.binding != challenge.binding {
            Some(DenialReason::BindingMismatch)
        } else if request.profile != challenge.profile {
            Some(DenialReason::ProfileMismatch)
        } else if request.binding.policy_revision != self.current_policy_revision {
            Some(DenialReason::StalePolicy)
        } else if self
            .revoked_generations
            .contains(&request.binding.generation_id)
        {
            Some(DenialReason::RevokedGeneration)
        } else {
            match challenge.profile {
                BootProfile::ProtectedApproved => None,
                BootProfile::DevelopmentMutable => Some(DenialReason::MutableBoot),
                BootProfile::Unknown => Some(DenialReason::UnknownBootProfile),
            }
        };

        let denial = if denial.is_none() {
            appraisal_policy.and_then(
                |(appraisal, now_ms, max_observation_age_ms, max_revocation_age_ms)| {
                    Some(match appraisal {
                        None => DenialReason::MissingAppraisal,
                        Some(appraisal) => match check_appraisal(
                            appraisal,
                            &request.binding,
                            now_ms,
                            max_observation_age_ms,
                            max_revocation_age_ms,
                        ) {
                            Ok(()) => return None,
                            Err(reason) => reason,
                        },
                    })
                },
            )
        } else {
            denial
        };

        if let Some(reason) = denial {
            return UnlockDecision::Denied(reason);
        }

        self.protector_release_attempts = self.protector_release_attempts.saturating_add(1);
        match self.protector.release() {
            Ok(()) => UnlockDecision::Grant,
            Err(reason) => UnlockDecision::Denied(reason),
        }
    }

    fn remember_consumed(&mut self, challenge_id: &str) {
        self.consumed_challenges.insert(challenge_id.to_owned());
        self.consumed_order.push_back(challenge_id.to_owned());
        while self.consumed_order.len() > MAX_RECENT_CONSUMED_CHALLENGES {
            if let Some(expired) = self.consumed_order.pop_front() {
                self.consumed_challenges.remove(&expired);
            }
        }
    }
}

fn check_appraisal(
    appraisal: &AppraisedBoot,
    binding: &UnlockBinding,
    now_ms: u64,
    max_observation_age_ms: u64,
    max_revocation_age_ms: u64,
) -> Result<(), DenialReason> {
    if appraisal.authenticated_session_id() != binding.authenticated_session_id
        || appraisal.device_id() != binding.device_id
        || appraisal.generation_id() != binding.generation_id
        || appraisal.control_revision() != binding.policy_revision
        || !appraisal
            .measurement_digest()
            .eq_ignore_ascii_case(&binding.measurement_digest)
        || appraisal.mode() != BootMode::Protected
    {
        return Err(DenialReason::AppraisalMismatch);
    }
    if now_ms < appraisal.appraised_at_ms()
        || now_ms > appraisal.valid_until_ms()
        || now_ms.saturating_sub(appraisal.appraised_at_ms()) > max_observation_age_ms
        || !appraisal.revocation_current()
        || now_ms.saturating_sub(appraisal.revocation_checked_at_ms()) > max_revocation_age_ms
    {
        return Err(DenialReason::StaleAppraisal);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot_integrity::{AppraisalRequest, BootEvidence};
    use ed25519_dalek::{Signer, SigningKey};

    fn binding() -> UnlockBinding {
        UnlockBinding {
            authenticated_session_id: "s1".into(),
            device_id: "d1".into(),
            generation_id: "g1".into(),
            measurement_digest: "b".repeat(64),
            volume_id: "v1".into(),
            key_epoch: 4,
            policy_revision: "p7".into(),
        }
    }

    fn fixture() -> UnlockModel {
        UnlockModel::new("p7", FakeProtector::accepting())
    }

    fn make_request(model: &mut UnlockModel, profile: BootProfile) -> UnlockRequest {
        let binding = binding();
        UnlockRequest {
            challenge_id: model.issue_challenge(binding.clone(), profile).unwrap(),
            binding,
            profile,
        }
    }

    fn submit_expect(request: &UnlockRequest, model: &mut UnlockModel, expected: UnlockDecision) {
        let serialized_input = serde_json::to_string(request).unwrap();
        let decision = model.submit(request);
        let serialized_output = serde_json::to_string(&decision).unwrap();
        let serialized_error = match &decision {
            UnlockDecision::Denied(reason) => serde_json::to_string(reason).unwrap(),
            UnlockDecision::Grant => String::new(),
        };
        // This model has no log sink or secret-bearing field. Keep explicit
        // serialization assertions so future fields cannot silently add one.
        let captured_logs = String::new();
        for text in [
            &serialized_input,
            &serialized_output,
            &serialized_error,
            &captured_logs,
        ] {
            assert!(!text.contains("DEK"));
            assert!(!text.contains("key_bytes"));
            assert!(!text.contains("secret_material"));
        }
        assert_eq!(decision, expected);
        assert_eq!(model.user_vault_state(), UserVaultState::Locked);
    }

    fn appraised_boot(
        binding: &UnlockBinding,
        now_ms: u64,
        revocation_checked_at_ms: u64,
        mode: BootMode,
    ) -> AppraisedBoot {
        let key = SigningKey::from_bytes(&[31; 32]);
        let mut evidence = BootEvidence {
            version: 1,
            subject_id: "node-1".into(),
            boot_id: "boot-1".into(),
            authenticated_session_id: binding.authenticated_session_id.clone(),
            device_id: binding.device_id.clone(),
            observed_at_ms: 9_500,
            valid_until_ms: 20_000,
            revocation_checked_at_ms,
            revocation_current: true,
            generation_id: binding.generation_id.clone(),
            artifact_sha256: "a".repeat(64),
            measurement_digest: binding.measurement_digest.clone(),
            mode,
            control_revision: binding.policy_revision.clone(),
            transition_receipt_id: "transition-1".into(),
            signature_hex: String::new(),
        };
        evidence.signature_hex = key
            .sign(&evidence.signing_message().unwrap())
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let appraisal_request = AppraisalRequest {
            now_ms,
            max_observation_age_ms: 2_000,
            max_revocation_age_ms: 2_000,
            subject_id: evidence.subject_id.clone(),
            boot_id: evidence.boot_id.clone(),
            authenticated_session_id: binding.authenticated_session_id.clone(),
            device_id: binding.device_id.clone(),
            generation_id: binding.generation_id.clone(),
            artifact_sha256: evidence.artifact_sha256.clone(),
            measurement_digest: binding.measurement_digest.clone(),
            control_revision: binding.policy_revision.clone(),
            transition_receipt_id: evidence.transition_receipt_id.clone(),
        };
        evidence
            .appraise(key.verifying_key().as_bytes(), &appraisal_request)
            .unwrap()
    }

    fn appraised_submit(
        model: &mut UnlockModel,
        request: &UnlockRequest,
        appraisal: Option<&AppraisedBoot>,
        now_ms: u64,
        max_age: u64,
        max_revocation_age: u64,
    ) -> UnlockDecision {
        model.submit_with_appraisal(request, appraisal, now_ms, max_age, max_revocation_age)
    }

    fn assert_denied_before_release(
        model: &UnlockModel,
        decision: UnlockDecision,
        expected: DenialReason,
    ) {
        assert_eq!(decision, UnlockDecision::Denied(expected));
        assert_eq!(model.protector_release_attempts(), 0);
        assert_eq!(model.user_vault_state(), UserVaultState::Locked);
    }

    #[test]
    fn appraised_boot_is_required_before_fake_protector_release() {
        let mut model = fixture();
        let request = make_request(&mut model, BootProfile::ProtectedApproved);
        let appraisal = appraised_boot(&request.binding, 10_000, 9_500, BootMode::Protected);
        assert_eq!(
            appraised_submit(&mut model, &request, Some(&appraisal), 10_500, 1_000, 1_000),
            UnlockDecision::Grant
        );
        assert_eq!(model.protector_release_attempts(), 1);
        assert_eq!(model.user_vault_state(), UserVaultState::Locked);

        let mut model = fixture();
        let req2 = make_request(&mut model, BootProfile::ProtectedApproved);
        let decision = appraised_submit(&mut model, &req2, None, 10_500, 1_000, 1_000);
        assert_denied_before_release(&model, decision, DenialReason::MissingAppraisal);
    }

    #[test]
    fn strict_bounded_wire_path_reaches_appraised_decision_without_secret_output() {
        let mut model = fixture();
        let request = make_request(&mut model, BootProfile::ProtectedApproved);
        let appraisal = appraised_boot(&request.binding, 10_000, 9_500, BootMode::Protected);
        let wire = serde_json::to_vec(&request).unwrap();
        let response = model
            .submit_wire_with_appraisal(&wire, Some(&appraisal), 10_500, 1_000, 1_000)
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<UnlockDecision>(&response).unwrap(),
            UnlockDecision::Grant
        );
        assert_eq!(model.protector_release_attempts(), 1);
        assert_eq!(model.user_vault_state(), UserVaultState::Locked);
        let text = String::from_utf8(response).unwrap();
        assert!(!text.contains("DEK"));
        assert!(!text.contains("key_bytes"));
    }

    #[test]
    fn wire_parser_rejects_duplicate_unknown_malformed_and_oversized_requests_pre_effect() {
        let mut model = fixture();
        let request = make_request(&mut model, BootProfile::ProtectedApproved);
        let appraisal = appraised_boot(&request.binding, 10_000, 9_500, BootMode::Protected);
        let valid = serde_json::to_vec(&request).unwrap();
        let duplicate = br#"{"challenge_id":"c1","challenge_id":"c1"}"#;
        let unknown =
            br#"{"challenge_id":"c1","binding":{},"profile":"protected-approved","dek":"secret"}"#;
        for (wire, expected) in [
            (duplicate.as_slice(), UnlockWireError::InvalidJson),
            (unknown.as_slice(), UnlockWireError::InvalidShape),
            (b"not json".as_slice(), UnlockWireError::InvalidJson),
            (
                &vec![b'x'; MAX_UNLOCK_REQUEST_BYTES + 1],
                UnlockWireError::TooLarge,
            ),
        ] {
            assert_eq!(
                model.submit_wire_with_appraisal(wire, Some(&appraisal), 10_500, 1_000, 1_000),
                Err(expected)
            );
        }
        assert_eq!(model.protector_release_attempts(), 0);
        // Parser rejection did not consume the challenge; the exact valid
        // message can still be evaluated once by the verifier model.
        let response = model
            .submit_wire_with_appraisal(&valid, Some(&appraisal), 10_500, 1_000, 1_000)
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<UnlockDecision>(&response).unwrap(),
            UnlockDecision::Grant
        );
        assert_eq!(model.protector_release_attempts(), 1);
        assert_eq!(model.user_vault_state(), UserVaultState::Locked);
    }

    #[test]
    fn appraisal_binding_mismatches_are_denied_before_release() {
        for change in 0..5 {
            let mut model = fixture();
            let request = make_request(&mut model, BootProfile::ProtectedApproved);
            let mut altered = request.binding.clone();
            match change {
                0 => altered.authenticated_session_id = "other-session".into(),
                1 => altered.device_id = "other-device".into(),
                2 => altered.generation_id = "other-generation".into(),
                3 => altered.measurement_digest = "c".repeat(64),
                _ => altered.policy_revision = "p6".into(),
            }
            let appraisal = appraised_boot(&altered, 10_000, 9_500, BootMode::Protected);
            let decision =
                appraised_submit(&mut model, &request, Some(&appraisal), 10_500, 1_000, 1_000);
            assert_denied_before_release(&model, decision, DenialReason::AppraisalMismatch);
        }
    }

    #[test]
    fn appraisal_protected_mode_freshness_and_revocation_are_enforced_before_release() {
        let mut model = fixture();
        let request = make_request(&mut model, BootProfile::ProtectedApproved);
        let appraisal = appraised_boot(&request.binding, 10_000, 9_500, BootMode::Protected);
        let decision =
            appraised_submit(&mut model, &request, Some(&appraisal), 11_001, 1_000, 1_000);
        assert_denied_before_release(&model, decision, DenialReason::StaleAppraisal);

        let mut model = fixture();
        let req2 = make_request(&mut model, BootProfile::ProtectedApproved);
        let appraisal = appraised_boot(&req2.binding, 10_000, 9_000, BootMode::Protected);
        let decision = appraised_submit(&mut model, &req2, Some(&appraisal), 10_500, 1_000, 1_000);
        assert_denied_before_release(&model, decision, DenialReason::StaleAppraisal);

        let mut model = fixture();
        let req3 = make_request(&mut model, BootProfile::ProtectedApproved);
        let appraisal = appraised_boot(&req3.binding, 10_000, 9_500, BootMode::Flexible);
        let decision = appraised_submit(&mut model, &req3, Some(&appraisal), 10_500, 1_000, 1_000);
        assert_denied_before_release(&model, decision, DenialReason::AppraisalMismatch);
    }

    #[test]
    fn v1_approved_grants_and_keeps_user_vault_locked() {
        let mut model = fixture();
        let request = make_request(&mut model, BootProfile::ProtectedApproved);
        assert_eq!(request.challenge_id, "c1");
        submit_expect(&request, &mut model, UnlockDecision::Grant);
    }

    #[test]
    fn v2_replay_is_denied() {
        let mut model = fixture();
        let request = make_request(&mut model, BootProfile::ProtectedApproved);
        submit_expect(&request, &mut model, UnlockDecision::Grant);
        submit_expect(
            &request,
            &mut model,
            UnlockDecision::Denied(DenialReason::Replay),
        );
    }

    #[test]
    fn v3_wrong_session_is_denied_and_consumes_challenge() {
        let mut model = fixture();
        let mut request = make_request(&mut model, BootProfile::ProtectedApproved);
        request.binding.authenticated_session_id = "s2".into();
        submit_expect(
            &request,
            &mut model,
            UnlockDecision::Denied(DenialReason::BindingMismatch),
        );
        submit_expect(
            &request,
            &mut model,
            UnlockDecision::Denied(DenialReason::Replay),
        );
    }

    #[test]
    fn v4_device_volume_and_epoch_mismatches_are_denied() {
        for change in 0..3 {
            let mut model = fixture();
            let mut request = make_request(&mut model, BootProfile::ProtectedApproved);
            match change {
                0 => request.binding.device_id = "d2".into(),
                1 => request.binding.volume_id = "v2".into(),
                _ => request.binding.key_epoch += 1,
            }
            submit_expect(
                &request,
                &mut model,
                UnlockDecision::Denied(DenialReason::BindingMismatch),
            );
        }
    }

    #[test]
    fn v5_generation_and_measurement_mismatches_are_denied() {
        for change in 0..2 {
            let mut model = fixture();
            let mut request = make_request(&mut model, BootProfile::ProtectedApproved);
            if change == 0 {
                request.binding.generation_id = "g2".into();
            } else {
                request.binding.measurement_digest = "m2".into();
            }
            submit_expect(
                &request,
                &mut model,
                UnlockDecision::Denied(DenialReason::BindingMismatch),
            );
        }
    }

    #[test]
    fn v6_stale_policy_is_denied() {
        let mut model = fixture();
        let request = make_request(&mut model, BootProfile::ProtectedApproved);
        model.set_current_policy("p8");
        submit_expect(
            &request,
            &mut model,
            UnlockDecision::Denied(DenialReason::StalePolicy),
        );
    }

    #[test]
    fn v7_revoked_generation_is_denied() {
        let mut model = fixture();
        let request = make_request(&mut model, BootProfile::ProtectedApproved);
        model.revoke_generation("g1");
        submit_expect(
            &request,
            &mut model,
            UnlockDecision::Denied(DenialReason::RevokedGeneration),
        );
    }

    #[test]
    fn v8_mutable_boot_is_denied() {
        let mut model = fixture();
        let request = make_request(&mut model, BootProfile::DevelopmentMutable);
        submit_expect(
            &request,
            &mut model,
            UnlockDecision::Denied(DenialReason::MutableBoot),
        );
    }

    #[test]
    fn v9_unknown_boot_is_denied() {
        let mut model = fixture();
        let request = make_request(&mut model, BootProfile::Unknown);
        submit_expect(
            &request,
            &mut model,
            UnlockDecision::Denied(DenialReason::UnknownBootProfile),
        );
    }

    #[test]
    fn caller_cannot_change_challenged_boot_profile() {
        let mut model = fixture();
        let mut request = make_request(&mut model, BootProfile::DevelopmentMutable);
        request.profile = BootProfile::ProtectedApproved;
        submit_expect(
            &request,
            &mut model,
            UnlockDecision::Denied(DenialReason::ProfileMismatch),
        );
    }

    #[test]
    fn v10_expired_challenge_is_denied() {
        let mut model = fixture();
        let request = make_request(&mut model, BootProfile::ProtectedApproved);
        model.advance_to(6);
        submit_expect(
            &request,
            &mut model,
            UnlockDecision::Denied(DenialReason::ExpiredChallenge),
        );
    }

    #[test]
    fn unknown_challenge_is_typed_denial() {
        let mut model = fixture();
        let request = UnlockRequest {
            challenge_id: "missing".into(),
            binding: binding(),
            profile: BootProfile::ProtectedApproved,
        };
        submit_expect(
            &request,
            &mut model,
            UnlockDecision::Denied(DenialReason::UnknownChallenge),
        );
    }

    #[test]
    fn challenge_and_replay_state_are_bounded() {
        let mut model = fixture();
        for _ in 0..MAX_OUTSTANDING_CHALLENGES {
            model
                .issue_challenge(binding(), BootProfile::ProtectedApproved)
                .unwrap();
        }
        assert_eq!(model.challenges.len(), MAX_OUTSTANDING_CHALLENGES);
        assert_eq!(
            model.issue_challenge(binding(), BootProfile::ProtectedApproved),
            Err(ChallengeIssueError::Capacity)
        );

        // Unknown attacker-chosen IDs must not be retained as replay state.
        let unknown = UnlockRequest {
            challenge_id: "not-issued".into(),
            binding: binding(),
            profile: BootProfile::ProtectedApproved,
        };
        for _ in 0..MAX_RECENT_CONSUMED_CHALLENGES + 1 {
            assert_eq!(
                model.submit(&unknown),
                UnlockDecision::Denied(DenialReason::UnknownChallenge)
            );
        }
        assert!(model.consumed_challenges.is_empty());

        // Expired outstanding entries are reclaimed on issuance.
        model.advance_to(6);
        model
            .issue_challenge(binding(), BootProfile::ProtectedApproved)
            .unwrap();
        assert_eq!(model.challenges.len(), 1);

        for _ in 0..MAX_RECENT_CONSUMED_CHALLENGES + 1 {
            let request = make_request(&mut model, BootProfile::ProtectedApproved);
            assert_eq!(model.submit(&request), UnlockDecision::Grant);
        }
        assert_eq!(model.consumed_order.len(), MAX_RECENT_CONSUMED_CHALLENGES);
        assert_eq!(
            model.consumed_challenges.len(),
            MAX_RECENT_CONSUMED_CHALLENGES
        );
    }

    #[test]
    fn rejecting_protector_denies_without_key_output() {
        let mut model = UnlockModel::new("p7", FakeProtector::rejecting());
        let request = make_request(&mut model, BootProfile::ProtectedApproved);
        submit_expect(
            &request,
            &mut model,
            UnlockDecision::Denied(DenialReason::ProtectorRejected),
        );
    }
}
