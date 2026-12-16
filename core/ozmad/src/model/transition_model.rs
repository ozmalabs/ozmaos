//! Synthetic mode-transition and data-duty model for task 1E.
//!
//! The consistency rules mirror the pinned SDK boot-integrity reference
//! checker. This model does not execute Control policy, verify evidence, or
//! appraise a boot generation.

#[derive(Clone, Debug, PartialEq, Eq)]
struct State {
    mode: &'static str,
    generation: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Mode,
    Activation,
    Rollback,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Requested,
    Denied,
    Applied,
    Verified,
    Uncertain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DutyOutcome {
    Pending,
    Blocked,
    Verified,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DataPolicy {
    Retain,
    Reseal,
    Deny,
}

#[derive(Clone, Debug)]
struct Duty {
    id: &'static str,
    outcome: DutyOutcome,
    has_evidence: bool,
}

#[derive(Clone, Debug)]
struct Transition {
    id: &'static str,
    kind: Kind,
    from: State,
    to: State,
    base: &'static str,
    status: Status,
    requester: &'static str,
    approver: &'static str,
    local_mode_change_authorized: bool,
    recorded_at: u64,
    duties: Vec<Duty>,
    receipts: Vec<&'static str>,
    generation_receipt_request: Option<&'static str>,
    generation_plan: Option<&'static str>,
    rollback_reason: Option<&'static str>,
}

#[derive(Clone, Debug)]
struct Claim {
    mode: &'static str,
    active_generation: &'static str,
    appraised: bool,
    appraised_generation: Option<&'static str>,
    appraisal_fresh: bool,
    local_mode_required: bool,
    observed_at: u64,
    transitions: Vec<Transition>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Error {
    NoOp,
    SameMode,
    SameGeneration,
    StaleBase,
    RecordedAfterObservation,
    SelfAuthorized,
    BlockedDutyMustHold,
    UnmetDutyApplied,
    VerifiedDutyMissingEvidence,
    VerifiedMissingReceipt,
    MissingRollbackReason,
    ProtectedNeedsFreshAppraisal,
    DataPolicyDenied,
    LocalModeChangeRequired,
    LatestVerifiedMismatch,
    VerifiedNeedsAppraisal,
    MissingGenerationReceipt,
    UncertainGenerationReceipt,
    MismatchedGenerationReceipt,
}

impl Transition {
    fn validate_with_generation_receipt(
        &self,
        manager: &ozmad::generation_management::GenerationManager,
        caller_id: &str,
        observation_at: u64,
    ) -> Result<(), Error> {
        if self.status != Status::Verified {
            return self.validate(observation_at);
        }
        let request_id = self
            .generation_receipt_request
            .ok_or(Error::MissingGenerationReceipt)?;
        let plan = self
            .generation_plan
            .ok_or(Error::MissingGenerationReceipt)?;
        let generation = self
            .to
            .generation
            .parse::<u64>()
            .map_err(|_| Error::MismatchedGenerationReceipt)?;
        match manager
            .verify_transition_receipt(caller_id, request_id, generation, plan)
            .map_err(|_| Error::UncertainGenerationReceipt)?
        {
            Ok(_) => self.validate(observation_at),
            Err(ozmad::generation_management::Failure::NotFound) => {
                Err(Error::MissingGenerationReceipt)
            }
            Err(ozmad::generation_management::Failure::Uncertain) => {
                Err(Error::UncertainGenerationReceipt)
            }
            Err(_) => Err(Error::MismatchedGenerationReceipt),
        }
    }

    fn validate(&self, observation_at: u64) -> Result<(), Error> {
        if self.from == self.to {
            return Err(Error::NoOp);
        }
        match self.kind {
            Kind::Mode if self.from.mode == self.to.mode => return Err(Error::SameMode),
            Kind::Activation | Kind::Rollback if self.from.generation == self.to.generation => {
                return Err(Error::SameGeneration)
            }
            _ => {}
        }
        if self.base != self.from.generation {
            return Err(Error::StaleBase);
        }
        if self.recorded_at > observation_at {
            return Err(Error::RecordedAfterObservation);
        }
        if self.requester == self.approver {
            return Err(Error::SelfAuthorized);
        }
        if self.kind == Kind::Rollback && self.rollback_reason.is_none() {
            return Err(Error::MissingRollbackReason);
        }
        let blocked = self
            .duties
            .iter()
            .any(|duty| duty.outcome == DutyOutcome::Blocked);
        let unmet = self
            .duties
            .iter()
            .any(|duty| duty.outcome != DutyOutcome::Verified);
        if blocked && !matches!(self.status, Status::Denied | Status::Requested) {
            return Err(Error::BlockedDutyMustHold);
        }
        if unmet && matches!(self.status, Status::Applied | Status::Verified) {
            return Err(Error::UnmetDutyApplied);
        }
        if self
            .duties
            .iter()
            .any(|duty| duty.outcome == DutyOutcome::Verified && !duty.has_evidence)
        {
            return Err(Error::VerifiedDutyMissingEvidence);
        }
        if self.status == Status::Verified && self.receipts.is_empty() {
            return Err(Error::VerifiedMissingReceipt);
        }
        Ok(())
    }
}

impl Claim {
    fn validate(&self, data_policy: DataPolicy) -> Result<(), Error> {
        if self.mode == "protected"
            && (!self.appraised
                || !self.appraisal_fresh
                || self.appraised_generation != Some(self.active_generation))
        {
            return Err(Error::ProtectedNeedsFreshAppraisal);
        }
        let mut ids = std::collections::HashSet::new();
        for transition in &self.transitions {
            if !ids.insert(transition.id) {
                return Err(Error::NoOp);
            }
            transition.validate(self.observed_at)?;
            if self.local_mode_required
                && transition.kind == Kind::Mode
                && !transition.local_mode_change_authorized
            {
                return Err(Error::LocalModeChangeRequired);
            }
            if transition.to.mode == "protected"
                && transition.from.mode != "protected"
                && (!self.appraised
                    || !self.appraisal_fresh
                    || self.appraised_generation != Some(transition.to.generation))
            {
                return Err(Error::ProtectedNeedsFreshAppraisal);
            }
            if transition.to.mode == "development"
                && data_policy == DataPolicy::Deny
                && transition.status != Status::Denied
            {
                return Err(Error::DataPolicyDenied);
            }
        }
        if let Some(last) = self
            .transitions
            .iter()
            .filter(|transition| transition.status == Status::Verified)
            .max_by_key(|transition| transition.recorded_at)
        {
            if last.to.mode != self.mode || last.to.generation != self.active_generation {
                return Err(Error::LatestVerifiedMismatch);
            }
            if !self.appraised {
                return Err(Error::VerifiedNeedsAppraisal);
            }
        }
        Ok(())
    }

    fn can_establish_mode(&self, required_mode: &str) -> bool {
        self.validate(DataPolicy::Retain).is_ok()
            && self.appraised
            && self.mode == required_mode
            && !self
                .transitions
                .iter()
                .any(|transition| transition.status == Status::Uncertain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn transition(kind: Kind, from: State, to: State) -> Transition {
        Transition {
            id: "t1",
            kind,
            base: from.generation,
            from,
            to,
            status: Status::Verified,
            requester: "alice",
            approver: "bob",
            local_mode_change_authorized: true,
            recorded_at: 10,
            duties: vec![Duty {
                id: "duty-1",
                outcome: DutyOutcome::Verified,
                has_evidence: true,
            }],
            receipts: vec!["receipt-1"],
            generation_receipt_request: None,
            generation_plan: None,
            rollback_reason: None,
        }
    }

    fn claim(mode: &'static str, generation: &'static str, transition: Transition) -> Claim {
        Claim {
            mode,
            active_generation: generation,
            appraised: true,
            appraised_generation: Some(generation),
            appraisal_fresh: true,
            local_mode_required: false,
            observed_at: 20,
            transitions: vec![transition],
        }
    }

    #[test]
    fn verified_rollback_requires_matching_committed_generation_receipt() {
        use ozmad::generation_management::{
            EffectDisposition, Failure, GenerationManager, Mutation, ReceiptState,
        };
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ozma-transition-generation-receipt-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        let mut rollback = transition(
            Kind::Rollback,
            State {
                mode: "protected",
                generation: "B",
            },
            State {
                mode: "protected",
                generation: "5",
            },
        );
        rollback.rollback_reason = Some("synthetic rollback");
        rollback.generation_receipt_request = Some("rollback-r5");
        rollback.generation_plan = Some("plan-9");

        let missing = GenerationManager::initialize(
            dir.join("missing.json"),
            "binding-1".into(),
            4,
            "plan-9".into(),
        )
        .unwrap();
        assert_eq!(
            rollback.validate_with_generation_receipt(&missing, "caller-A", 20),
            Err(Error::MissingGenerationReceipt)
        );

        let mut uncertain = GenerationManager::initialize(
            dir.join("uncertain.json"),
            "binding-1".into(),
            4,
            "plan-9".into(),
        )
        .unwrap();
        assert_eq!(
            uncertain
                .mutate(
                    "caller-A",
                    true,
                    Mutation::Reconcile {
                        request_id: "rollback-r5".into(),
                        expected_generation: 4,
                        plan_revision: "plan-9".into(),
                    },
                    EffectDisposition::Uncertain
                )
                .unwrap(),
            Err(Failure::Uncertain)
        );
        assert_eq!(
            rollback.validate_with_generation_receipt(&uncertain, "caller-A", 20),
            Err(Error::UncertainGenerationReceipt)
        );

        let mut committed = GenerationManager::initialize(
            dir.join("committed.json"),
            "binding-1".into(),
            4,
            "plan-9".into(),
        )
        .unwrap();
        assert_eq!(
            committed
                .mutate(
                    "caller-A",
                    true,
                    Mutation::Reconcile {
                        request_id: "rollback-r5".into(),
                        expected_generation: 4,
                        plan_revision: "plan-9".into(),
                    },
                    EffectDisposition::Cutover
                )
                .unwrap()
                .unwrap()
                .state,
            ReceiptState::Cutover
        );
        assert_eq!(
            rollback.validate_with_generation_receipt(&committed, "caller-A", 20),
            Ok(())
        );

        let mut wrong_generation = rollback.clone();
        wrong_generation.to.generation = "6";
        assert_eq!(
            wrong_generation.validate_with_generation_receipt(&committed, "caller-A", 20),
            Err(Error::MismatchedGenerationReceipt)
        );
        let mut wrong_plan = rollback.clone();
        wrong_plan.generation_plan = Some("plan-other");
        assert_eq!(
            wrong_plan.validate_with_generation_receipt(&committed, "caller-A", 20),
            Err(Error::MismatchedGenerationReceipt)
        );

        drop(missing);
        drop(uncertain);
        drop(committed);
        let _ = fs::remove_dir_all(&dir);
    }

    fn test_generation_intent(
        dir: &std::path::Path,
        id: &str,
        bytes: &[u8],
        key: &SigningKey,
    ) -> ozmad::generation::GenerationEnvelope {
        let artifact = dir.join(format!("{id}.bin"));
        fs::write(&artifact, bytes).unwrap();
        let mut intent = ozmad::generation::PqcGenerationIntent {
            version: 2,
            signature_algorithm: "ml-dsa-65-v1".into(),
            signer_key_id: String::new(),
            generation_id: id.into(),
            rollback_index: 1,
            artifact_path: artifact.display().to_string(),
            artifact_sha256: format!("{:x}", Sha256::digest(bytes)),
            signature_hex: String::new(),
        };
        intent
            .sign_with_seed(key.verifying_key().as_bytes())
            .unwrap();
        intent.into()
    }

    fn update_trust(key: &SigningKey) -> ozmad::update_transaction::UpdateTrust {
        let generation =
            PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, key.verifying_key().as_bytes()).unwrap();
        let mut outcome_seed = *key.verifying_key().as_bytes();
        outcome_seed[0] ^= 0xa5;
        let outcome = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &outcome_seed).unwrap();
        ozmad::update_transaction::UpdateTrust::with_outcome_signer(
            ozmad::generation::GenerationTrustKey::MlDsa65(
                generation.public_key().as_ref().to_vec(),
            ),
            ozmad::update_transaction::TrialOutcomeTrustKey::MlDsa65(
                outcome.public_key().as_ref().to_vec(),
            ),
        )
    }

    #[test]
    fn joined_local_trial_rollback_settings_receipt_and_boot_appraisal() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ozma-joined-reference-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        // Local test signer and metadata transaction: stage B, then simulate
        // a failed trial and persist rollback to the signed A generation.
        let key = SigningKey::from_bytes(&[19; 32]);
        let active = test_generation_intent(&dir, "A", b"synthetic generation A", &key);
        let recovery = test_generation_intent(&dir, "recovery", b"synthetic recovery", &key);
        let candidate = test_generation_intent(&dir, "B", b"synthetic generation B", &key);
        let standby_digest = candidate.artifact_sha256.clone();
        let journal = dir.join("update.json");
        let mut update = ozmad::update_transaction::UpdateTransaction::initialize_with_trust(
            &journal,
            unsafe { libc::geteuid() },
            update_trust(&key),
            active.clone(),
            recovery,
        )
        .unwrap();
        update.begin_trial(candidate).unwrap();
        assert_eq!(update.trial_generation(), Some("B"));
        drop(update);
        let mut update = ozmad::update_transaction::UpdateTransaction::open_with_trust(
            &journal,
            unsafe { libc::geteuid() },
            update_trust(&key),
        )
        .unwrap();
        // Persist a signed test outcome for the exact trial revision and boot
        // attempt. This replaces the boolean rollback shortcut so the joined
        // boot claim below can bind to the transaction's retained receipt.
        let mut trial_outcome = ozmad::update_transaction::TrialOutcomeAttestation {
            version: 2,
            signature_algorithm: Some("ml-dsa-65-v1".into()),
            signer_key_id: Some(String::new()),
            based_on_revision: update.revision(),
            generation_id: "B".into(),
            artifact_sha256: standby_digest.clone(),
            boot_attempt_id: "trial-attempt-B-1".into(),
            decision: ozmad::update_transaction::TrialOutcomeDecision::HealthRejected,
            signature_hex: String::new(),
        };
        let mut outcome_seed = *key.verifying_key().as_bytes();
        outcome_seed[0] ^= 0xa5;
        trial_outcome.sign_with_ml_dsa_seed(&outcome_seed).unwrap();
        update.apply_trial_outcome(trial_outcome.clone()).unwrap();
        drop(update);
        let update = ozmad::update_transaction::UpdateTransaction::open_with_trust(
            &journal,
            unsafe { libc::geteuid() },
            update_trust(&key),
        )
        .unwrap();
        assert_eq!(update.active_generation(), "A");
        assert_eq!(update.trial_generation(), None);
        assert_eq!(update.last_trial_outcome(), Some(&trial_outcome));
        assert_eq!(
            update.last_trial_outcome().unwrap().decision,
            ozmad::update_transaction::TrialOutcomeDecision::HealthRejected
        );
        let rollback_receipt_id = update.last_trial_outcome().unwrap().boot_attempt_id.clone();

        // Local process-crash settings provider preserves r1/r2 and the
        // original r2 receipt across close/reopen.
        let settings_path = dir.join("settings.json");
        let capability = "org.ozma.app.settings.private".to_string();
        let binding = ozmad::private_settings::HostBinding::from_trusted_host(
            "dashboard",
            "workspace",
            "instance-1",
            ozmad::private_settings::ManifestSettingsLimits {
                max_value_bytes: 1024,
                max_total_bytes: Some(4096),
            },
            std::slice::from_ref(&capability),
            true,
        )
        .unwrap();
        let mut settings =
            ozmad::private_settings::PrivateSettingsStore::open(&settings_path).unwrap();
        let r1 = settings
            .put(
                &binding,
                &ozmad::private_settings::PutRequest {
                    request_id: "write-r1".into(),
                    key: "setting".into(),
                    value: serde_json::json!(5),
                    expected_revision: 0,
                },
            )
            .unwrap();
        assert_eq!(r1.revision, 1);
        let r2_request = ozmad::private_settings::PutRequest {
            request_id: "write-r2".into(),
            key: "setting".into(),
            value: serde_json::json!(6),
            expected_revision: r1.revision,
        };
        let r2 = settings.put(&binding, &r2_request).unwrap();
        assert_eq!(r2.revision, 2);
        drop(settings);
        let settings = ozmad::private_settings::PrivateSettingsStore::open(&settings_path).unwrap();
        assert_eq!(settings.lookup(&binding, "write-r2"), Ok(r2));
        assert_eq!(
            settings.get(&binding, "setting").unwrap().value,
            serde_json::json!(6)
        );

        // Signed synthetic evidence binds the active A artifact, current boot,
        // Control revision, and rollback receipt. No hardware evidence exists.
        let now = 11_000;
        let mut evidence = crate::boot_integrity::BootEvidence {
            version: 1,
            subject_id: "node-1".into(),
            boot_id: "boot-after-rollback".into(),
            authenticated_session_id: "session-1".into(),
            device_id: "device-1".into(),
            observed_at_ms: 10_000,
            valid_until_ms: 20_000,
            revocation_checked_at_ms: 9_500,
            revocation_current: true,
            generation_id: "A".into(),
            artifact_sha256: active.artifact_sha256.clone(),
            measurement_digest: "b".repeat(64),
            mode: crate::boot_integrity::BootMode::Protected,
            control_revision: "control-3".into(),
            transition_receipt_id: rollback_receipt_id.clone(),
            signature_hex: String::new(),
        };
        evidence.signature_hex = key
            .sign(&evidence.signing_message().unwrap())
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let request = crate::boot_integrity::AppraisalRequest {
            now_ms: now,
            max_observation_age_ms: 5_000,
            max_revocation_age_ms: 3_000,
            subject_id: "node-1".into(),
            boot_id: "boot-after-rollback".into(),
            authenticated_session_id: "session-1".into(),
            device_id: "device-1".into(),
            generation_id: "A".into(),
            artifact_sha256: active.artifact_sha256.clone(),
            measurement_digest: "b".repeat(64),
            control_revision: "control-3".into(),
            transition_receipt_id: rollback_receipt_id.clone(),
        };
        let appraisal = evidence
            .appraise(key.verifying_key().as_bytes(), &request)
            .unwrap();
        let mut rollback = transition(
            Kind::Rollback,
            State {
                mode: "protected",
                generation: "B",
            },
            State {
                mode: "protected",
                generation: "A",
            },
        );
        rollback.rollback_reason = Some("synthetic trial failed");
        rollback.recorded_at = 9_999;

        let evidence_ref = ozmad::boot_integrity_claim::ClaimRef {
            mesh: "model-evidence".into(),
            id: "boot-measurement-A".into(),
        };
        let sdk_activation = serde_json::json!({
            "id": "activate-B",
            "kind": "activation",
            "from": {"mode": "protected", "generation": "A"},
            "to": {"mode": "protected", "generation": "B"},
            "base": "A",
            "status": "applied",
            "recordedAt": 9_500,
            "requester": {"mesh": "mesh-1", "id": "update-service"},
            "approval": {"kind": "principal", "ref": {"mesh": "test-authority", "id": "update-policy"}},
            "decision": {"mesh": "control-model", "id": "decision-activate-B"},
            "policies": [{"ref": {"mesh": "control-model", "id": "control-3"}, "revision": "3"}],
            "receipts": [{"mesh": "boot-1", "id": "trial-B-selected"}],
            "duties": [],
        });
        let sdk_rollback = serde_json::json!({
            "id": rollback.id,
            "kind": "rollback",
            "from": {"mode": rollback.from.mode, "generation": rollback.from.generation},
            "to": {"mode": rollback.to.mode, "generation": rollback.to.generation},
            "base": rollback.base,
            "status": "verified",
            "recordedAt": rollback.recorded_at,
            "requester": {"mesh": "node-1", "id": rollback.requester},
            "approval": {"kind": "principal", "ref": {"mesh": "test-authority", "id": rollback.approver}},
            "decision": {"mesh": "control-model", "id": "decision-rollback-B-A"},
            "policies": [{"ref": {"mesh": "control-model", "id": "control-3"}, "revision": "3"}],
            "receipts": [{"mesh": "boot-1", "id": rollback_receipt_id}],
            "duties": [],
            "rollbackReason": rollback.rollback_reason,
        });
        let sdk_claim = ozmad::boot_integrity_claim::produce(
            &appraisal,
            &ozmad::boot_integrity_claim::ClaimContext {
                subject: ozmad::boot_integrity_claim::ClaimRef {
                    mesh: "mesh-1".into(),
                    id: "node-1".into(),
                },
                incarnation: "device-1".into(),
                profile_revision: "boot-policy-4".into(),
                revocation_source: ozmad::boot_integrity_claim::ClaimRef {
                    mesh: "test-authority".into(),
                    id: "revocation-list".into(),
                },
                verifier: ozmad::boot_integrity_claim::ClaimRef {
                    mesh: "model-only".into(),
                    id: "test-key-verifier".into(),
                },
                appraisal_policy: ozmad::boot_integrity_claim::ClaimRef {
                    mesh: "control-model".into(),
                    id: "control-3".into(),
                },
                appraisal_policy_revision: "3".into(),
                measurement_set: Some("synthetic-measurement-set".into()),
                evidence: vec![evidence_ref.clone()],
                effective_controls: vec![],
                active: ozmad::boot_integrity_claim::GenerationInput {
                    id: "A".into(),
                    digest: format!("sha256:{}", active.artifact_sha256),
                    signer: ozmad::boot_integrity_claim::ClaimRef {
                        mesh: "test-authority".into(),
                        id: "generation-key".into(),
                    },
                    role: "active",
                    artifact: Some("os"),
                    boot_evidence: vec![evidence_ref],
                },
                other_generations: vec![ozmad::boot_integrity_claim::GenerationInput {
                    id: "B".into(),
                    digest: format!("sha256:{standby_digest}"),
                    signer: ozmad::boot_integrity_claim::ClaimRef {
                        mesh: "test-authority".into(),
                        id: "generation-key".into(),
                    },
                    role: "standby",
                    artifact: Some("os"),
                    boot_evidence: vec![],
                }],
                transitions: vec![sdk_activation, sdk_rollback],
                limitations: vec![
                    "Test key and all verifier, policy, evidence, and authority references are caller supplied.".into(),
                ],
            },
        )
        .unwrap();
        assert_eq!(sdk_claim["claim"]["mode"], "protected");
        assert_eq!(sdk_claim["generations"][0]["id"], "A");
        assert_eq!(sdk_claim["generations"][0]["role"], "active");
        assert_eq!(sdk_claim["generations"][1]["id"], "B");
        assert_eq!(sdk_claim["generations"][1]["role"], "standby");
        assert_eq!(sdk_claim["transitions"].as_array().unwrap().len(), 2);
        assert_eq!(sdk_claim["transitions"][0]["kind"], "activation");
        assert_eq!(sdk_claim["transitions"][0]["from"]["generation"], "A");
        assert_eq!(sdk_claim["transitions"][0]["to"]["generation"], "B");
        assert_eq!(sdk_claim["transitions"][1]["kind"], "rollback");
        assert_eq!(sdk_claim["transitions"][1]["from"]["generation"], "B");
        assert_eq!(sdk_claim["transitions"][1]["to"]["generation"], "A");
        assert_eq!(
            sdk_claim["transitions"][1]["rollbackReason"],
            "synthetic trial failed"
        );
        let sdk_fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../docs/test-vectors/3b-local-boot-integrity-claim-v1.json"
        ))
        .unwrap();
        assert_eq!(sdk_claim, sdk_fixture);
        let mut joined = claim("protected", "A", rollback);
        joined.observed_at = now;
        joined.appraised = appraisal.mode() == crate::boot_integrity::BootMode::Protected;
        joined.appraisal_fresh = appraisal.appraised_at_ms() <= joined.observed_at;
        joined.appraised_generation = (appraisal.generation_id() == joined.active_generation)
            .then_some(joined.active_generation);
        assert!(joined.can_establish_mode("protected"));

        // A consumer asking the same evidence to authorize B is denied by
        // both the evidence binding and transition-generation check.
        let mut wrong_generation = request;
        wrong_generation.generation_id = "B".into();
        assert_eq!(
            evidence.appraise(key.verifying_key().as_bytes(), &wrong_generation),
            Err(crate::boot_integrity::AppraisalError::BindingMismatch(
                "active generation"
            ))
        );
        let mut wrong_claim = claim(
            "protected",
            "B",
            transition(
                Kind::Activation,
                State {
                    mode: "development",
                    generation: "A",
                },
                State {
                    mode: "protected",
                    generation: "B",
                },
            ),
        );
        wrong_claim.observed_at = now;
        wrong_claim.appraised = joined.appraised;
        wrong_claim.appraisal_fresh = joined.appraisal_fresh;
        wrong_claim.appraised_generation = joined.appraised_generation;
        assert_eq!(
            wrong_claim.validate(DataPolicy::Retain),
            Err(Error::ProtectedNeedsFreshAppraisal)
        );

        drop(settings);
        drop(update);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mode_change_and_image_activation_are_distinct_verified_transitions() {
        let mode_change = transition(
            Kind::Mode,
            State {
                mode: "flexible",
                generation: "A",
            },
            State {
                mode: "development",
                generation: "A",
            },
        );
        assert!(claim("development", "A", mode_change)
            .validate(DataPolicy::Retain)
            .is_ok());

        let activation = transition(
            Kind::Activation,
            State {
                mode: "flexible",
                generation: "A",
            },
            State {
                mode: "flexible",
                generation: "B",
            },
        );
        assert!(claim("flexible", "B", activation)
            .validate(DataPolicy::Retain)
            .is_ok());
    }

    #[test]
    fn rejects_noop_stale_base_and_self_authorized_transitions() {
        let same = State {
            mode: "flexible",
            generation: "A",
        };
        let noop = transition(Kind::Mode, same.clone(), same.clone());
        assert_eq!(noop.validate(20), Err(Error::NoOp));

        let mut stale = transition(
            Kind::Activation,
            same.clone(),
            State {
                mode: "flexible",
                generation: "B",
            },
        );
        stale.base = "older";
        assert_eq!(stale.validate(20), Err(Error::StaleBase));

        let mut self_approved = transition(
            Kind::Mode,
            same,
            State {
                mode: "development",
                generation: "A",
            },
        );
        self_approved.approver = self_approved.requester;
        assert_eq!(self_approved.validate(20), Err(Error::SelfAuthorized));
    }

    #[test]
    fn blocked_or_pending_duties_hold_transition_and_verified_duty_needs_evidence() {
        let from = State {
            mode: "flexible",
            generation: "A",
        };
        let to = State {
            mode: "development",
            generation: "A",
        };
        let mut blocked = transition(Kind::Mode, from.clone(), to.clone());
        blocked.duties[0].outcome = DutyOutcome::Blocked;
        assert_eq!(blocked.validate(20), Err(Error::BlockedDutyMustHold));
        blocked.status = Status::Denied;
        assert!(blocked.validate(20).is_ok());

        let mut pending = transition(Kind::Mode, from.clone(), to.clone());
        pending.duties[0].outcome = DutyOutcome::Pending;
        pending.status = Status::Applied;
        assert_eq!(pending.validate(20), Err(Error::UnmetDutyApplied));
        pending.status = Status::Requested;
        assert!(pending.validate(20).is_ok());

        let mut no_evidence = transition(Kind::Mode, from, to);
        assert_eq!(no_evidence.duties[0].id, "duty-1");
        no_evidence.duties[0].has_evidence = false;
        assert_eq!(
            no_evidence.validate(20),
            Err(Error::VerifiedDutyMissingEvidence)
        );
    }

    #[test]
    fn verified_transition_requires_receipt_and_matches_claimed_state() {
        let transition = transition(
            Kind::Mode,
            State {
                mode: "flexible",
                generation: "A",
            },
            State {
                mode: "development",
                generation: "A",
            },
        );
        let mut no_receipt = transition.clone();
        no_receipt.receipts.clear();
        assert_eq!(no_receipt.validate(20), Err(Error::VerifiedMissingReceipt));

        assert_eq!(
            claim("flexible", "A", transition.clone()).validate(DataPolicy::Retain),
            Err(Error::LatestVerifiedMismatch)
        );
        let mut self_reported = claim("development", "A", transition);
        self_reported.appraised = false;
        assert_eq!(
            self_reported.validate(DataPolicy::Retain),
            Err(Error::VerifiedNeedsAppraisal)
        );
    }

    #[test]
    fn data_policy_can_retain_reseal_or_deny_without_a_global_wipe() {
        let from = State {
            mode: "flexible",
            generation: "A",
        };
        let to = State {
            mode: "development",
            generation: "A",
        };
        for policy in [DataPolicy::Retain, DataPolicy::Reseal] {
            let transition = transition(Kind::Mode, from.clone(), to.clone());
            assert!(claim("development", "A", transition)
                .validate(policy)
                .is_ok());
        }
        let mut denied = transition(Kind::Mode, from, to);
        denied.status = Status::Denied;
        assert!(claim("development", "A", denied)
            .validate(DataPolicy::Deny)
            .is_ok());
        let applied = transition(
            Kind::Mode,
            State {
                mode: "flexible",
                generation: "A",
            },
            State {
                mode: "development",
                generation: "A",
            },
        );
        assert_eq!(
            claim("development", "A", applied).validate(DataPolicy::Deny),
            Err(Error::DataPolicyDenied)
        );
    }

    #[test]
    fn policy_can_require_a_locally_authorized_mode_change() {
        let transition = transition(
            Kind::Mode,
            State {
                mode: "flexible",
                generation: "A",
            },
            State {
                mode: "development",
                generation: "A",
            },
        );
        let mut claim = claim("development", "A", transition);
        claim.local_mode_required = true;
        claim.transitions[0].local_mode_change_authorized = false;
        assert_eq!(
            claim.validate(DataPolicy::Retain),
            Err(Error::LocalModeChangeRequired)
        );
        claim.transitions[0].local_mode_change_authorized = true;
        assert!(claim.validate(DataPolicy::Retain).is_ok());
    }

    #[test]
    fn returning_to_protected_requires_fresh_appraisal_for_target_generation() {
        let transition = transition(
            Kind::Mode,
            State {
                mode: "development",
                generation: "A",
            },
            State {
                mode: "protected",
                generation: "B",
            },
        );
        let mut claim = claim("protected", "B", transition);
        assert!(claim.validate(DataPolicy::Retain).is_ok());
        claim.appraisal_fresh = false;
        assert_eq!(
            claim.validate(DataPolicy::Retain),
            Err(Error::ProtectedNeedsFreshAppraisal)
        );
        claim.appraisal_fresh = true;
        claim.appraised_generation = Some("A");
        assert_eq!(
            claim.validate(DataPolicy::Retain),
            Err(Error::ProtectedNeedsFreshAppraisal)
        );
    }

    #[test]
    fn protected_claim_requires_fresh_appraisal_for_active_generation_after_activation() {
        let transition = transition(
            Kind::Activation,
            State {
                mode: "protected",
                generation: "A",
            },
            State {
                mode: "protected",
                generation: "B",
            },
        );
        let mut claim = claim("protected", "B", transition);
        assert!(claim.validate(DataPolicy::Retain).is_ok());
        claim.appraised_generation = Some("A");
        assert_eq!(
            claim.validate(DataPolicy::Retain),
            Err(Error::ProtectedNeedsFreshAppraisal)
        );
        claim.appraised_generation = Some("B");
        claim.appraisal_fresh = false;
        assert_eq!(
            claim.validate(DataPolicy::Retain),
            Err(Error::ProtectedNeedsFreshAppraisal)
        );
    }

    #[test]
    fn signed_appraisal_output_must_match_transition_target_generation() {
        use ed25519_dalek::{Signer, SigningKey};
        let key = SigningKey::from_bytes(&[19; 32]);
        let mut evidence = crate::boot_integrity::BootEvidence {
            version: 1,
            subject_id: "node-1".into(),
            boot_id: "boot-7".into(),
            authenticated_session_id: "session-1".into(),
            device_id: "device-1".into(),
            observed_at_ms: 10_000,
            valid_until_ms: 20_000,
            revocation_checked_at_ms: 9_500,
            revocation_current: true,
            generation_id: "A".into(),
            artifact_sha256: "a".repeat(64),
            measurement_digest: "b".repeat(64),
            mode: crate::boot_integrity::BootMode::Protected,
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
        let request = crate::boot_integrity::AppraisalRequest {
            now_ms: 11_000,
            max_observation_age_ms: 5_000,
            max_revocation_age_ms: 3_000,
            subject_id: "node-1".into(),
            boot_id: "boot-7".into(),
            authenticated_session_id: "session-1".into(),
            device_id: "device-1".into(),
            generation_id: "A".into(),
            artifact_sha256: "a".repeat(64),
            measurement_digest: "b".repeat(64),
            control_revision: "control-3".into(),
            transition_receipt_id: "transition-8".into(),
        };
        let appraisal = evidence
            .appraise(key.verifying_key().as_bytes(), &request)
            .unwrap();
        let transition_a = transition(
            Kind::Mode,
            State {
                mode: "development",
                generation: "A",
            },
            State {
                mode: "protected",
                generation: "A",
            },
        );
        let mut joined = claim("protected", "A", transition_a);
        joined.observed_at = 20_000;
        joined.appraised = appraisal.mode() == crate::boot_integrity::BootMode::Protected;
        joined.appraisal_fresh = appraisal.appraised_at_ms() <= joined.observed_at;
        joined.appraised_generation = (appraisal.generation_id() == joined.active_generation)
            .then_some(joined.active_generation);
        assert!(joined.validate(DataPolicy::Retain).is_ok());

        let wrong_target = transition(
            Kind::Mode,
            State {
                mode: "development",
                generation: "A",
            },
            State {
                mode: "protected",
                generation: "trial-B",
            },
        );
        let mut confused = claim("protected", "trial-B", wrong_target);
        confused.observed_at = 20_000;
        confused.appraised = appraisal.mode() == crate::boot_integrity::BootMode::Protected;
        confused.appraisal_fresh = appraisal.appraised_at_ms() <= confused.observed_at;
        confused.appraised_generation = (appraisal.generation_id() == confused.active_generation)
            .then_some(confused.active_generation);
        assert_eq!(
            confused.validate(DataPolicy::Retain),
            Err(Error::ProtectedNeedsFreshAppraisal)
        );
    }

    #[test]
    fn uncertain_transition_never_establishes_claimed_mode() {
        let mut uncertain = transition(
            Kind::Mode,
            State {
                mode: "flexible",
                generation: "A",
            },
            State {
                mode: "development",
                generation: "A",
            },
        );
        uncertain.status = Status::Uncertain;
        let claim = claim("development", "A", uncertain);
        assert!(claim.validate(DataPolicy::Retain).is_ok());
        assert!(!claim.can_establish_mode("development"));
    }
}
