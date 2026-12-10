//! Model-only adapter to the pinned SDK boot-integrity claim document.
//!
//! References in this document are caller supplied. Producing a structurally
//! consistent claim does not authenticate any provider or establish hardware provenance.
use crate::boot_integrity::{AppraisedBoot, BootMode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRef {
    pub mesh: String,
    pub id: String,
}

impl ClaimRef {
    fn valid(&self) -> bool {
        !self.mesh.is_empty() && !self.id.is_empty()
    }
    fn key(&self) -> (&str, &str) {
        (&self.mesh, &self.id)
    }
}

#[derive(Clone, Debug)]
pub struct GenerationInput {
    pub id: String,
    pub digest: String,
    pub signer: ClaimRef,
    pub role: &'static str,
    pub artifact: Option<&'static str>,
    pub boot_evidence: Vec<ClaimRef>,
}

#[derive(Clone, Debug)]
pub struct ClaimContext {
    pub subject: ClaimRef,
    pub incarnation: String,
    pub profile_revision: String,
    pub revocation_source: ClaimRef,
    pub verifier: ClaimRef,
    pub appraisal_policy: ClaimRef,
    pub appraisal_policy_revision: String,
    pub measurement_set: Option<String>,
    /// Evidence references covered by the caller's appraisal context.
    pub evidence: Vec<ClaimRef>,
    /// Required nonempty for flexible mode.
    pub effective_controls: Vec<(ClaimRef, String)>,
    pub active: GenerationInput,
    pub other_generations: Vec<GenerationInput>,
    /// Caller supplied SDK transition objects. They remain claims, not verified effects.
    pub transitions: Vec<Value>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimError {
    InvalidContext(&'static str),
    ActiveGenerationMismatch,
    EvidenceNotCovered,
    TransitionInconsistent,
}
impl std::fmt::Display for ClaimError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "boot integrity claim: {:?}", self)
    }
}
impl std::error::Error for ClaimError {}

/// Create a claim document after binding caller context to an existing appraisal.
/// `AppraisedBoot` only carries model evidence; the emitted status is deliberately
/// `appraised` under the caller's named verifier/policy and carries that limitation.
pub fn produce(appraised: &AppraisedBoot, context: &ClaimContext) -> Result<Value, ClaimError> {
    for r in [
        &context.subject,
        &context.revocation_source,
        &context.verifier,
        &context.appraisal_policy,
    ]
    .into_iter()
    .chain(context.evidence.iter())
    .chain(context.active.boot_evidence.iter())
    .chain(std::iter::once(&context.active.signer))
    {
        if !r.valid() {
            return Err(ClaimError::InvalidContext("empty reference"));
        }
    }
    if appraised.appraised_at_ms() >= appraised.valid_until_ms() {
        return Err(ClaimError::InvalidContext(
            "appraisal must precede evidence expiry",
        ));
    }
    if context.subject.id != appraised.subject_id()
        || context.incarnation != appraised.device_id()
        || context.active.id != appraised.generation_id()
        || !context
            .active
            .digest
            .eq_ignore_ascii_case(&format!("sha256:{}", appraised.artifact_sha256()))
    {
        return Err(ClaimError::ActiveGenerationMismatch);
    }
    if context.active.role != "active" {
        return Err(ClaimError::InvalidContext("active role required"));
    }
    if appraised.mode() == BootMode::Unknown {
        return Err(ClaimError::InvalidContext("unknown mode"));
    }
    if appraised.mode() == BootMode::Flexible && context.effective_controls.is_empty() {
        return Err(ClaimError::InvalidContext(
            "flexible mode requires effective controls",
        ));
    }
    if appraised.mode() != BootMode::Flexible && !context.effective_controls.is_empty() {
        return Err(ClaimError::InvalidContext(
            "effective controls only apply to flexible mode",
        ));
    }
    if context.evidence.is_empty() {
        return Err(ClaimError::InvalidContext("appraisal evidence required"));
    }
    let mut evidence_keys = BTreeSet::new();
    for e in &context.evidence {
        if !evidence_keys.insert(e.key()) {
            return Err(ClaimError::InvalidContext("duplicate evidence reference"));
        }
    }
    for value in [
        &context.incarnation,
        &context.profile_revision,
        &context.appraisal_policy_revision,
    ] {
        if value.is_empty() {
            return Err(ClaimError::InvalidContext("empty revision or incarnation"));
        }
    }
    validate_generation(&context.active)?;
    if context.active.boot_evidence.is_empty()
        || context
            .active
            .boot_evidence
            .iter()
            .any(|e| !evidence_keys.contains(&e.key()))
    {
        return Err(ClaimError::EvidenceNotCovered);
    }
    let mut generations = vec![generation_json(&context.active)];
    let mut ids = BTreeSet::from([context.active.id.as_str()]);
    let mut trial_count = 0;
    for generation in &context.other_generations {
        if !ids.insert(generation.id.as_str()) {
            return Err(ClaimError::InvalidContext("duplicate generation id"));
        }
        if generation.role == "active" {
            return Err(ClaimError::InvalidContext(
                "exactly one active generation required",
            ));
        }
        if generation.role == "trial" {
            trial_count += 1;
        }
        if trial_count > 1 {
            return Err(ClaimError::InvalidContext("at most one trial generation"));
        }
        validate_generation(generation)?;
        generations.push(generation_json(generation));
    }
    if generations.len() > 9 {
        return Err(ClaimError::InvalidContext("at most nine generations"));
    }
    validate_transitions(&context.transitions, appraised)?;
    let mode = match appraised.mode() {
        BootMode::Protected => "protected",
        BootMode::Flexible => "flexible",
        BootMode::Development => "development",
        BootMode::Unknown => unreachable!(),
    };
    let mut claim =
        json!({"mode": mode, "profileRevision": context.profile_revision, "status":"appraised"});
    if appraised.mode() == BootMode::Flexible {
        claim["effectiveControls"] = Value::Array(
            context
                .effective_controls
                .iter()
                .map(|(r, rev)| json!({"ref":r,"revision":rev}))
                .collect(),
        );
    }
    let mut limitations = context.limitations.clone();
    limitations.push("Model-only appraisal: evidence, verifier, policy, and references are caller supplied; no hardware provenance or independent authority is established.".into());
    let mut doc = json!({
        "schema":"org.ozma.boot-integrity-claim/1",
        "subject":context.subject,
        "observation":{"incarnation":context.incarnation,"bootId":appraised.boot_id(),"observedAt":appraised.observed_at_ms(),"validUntil":appraised.valid_until_ms(),"revocation":{"state":if appraised.revocation_current(){"current"}else{"revoked"},"checkedAt":appraised.revocation_checked_at_ms(),"source":context.revocation_source}},
        "claim":claim,
        "appraisal":{"verifier":context.verifier,"policy":{"ref":context.appraisal_policy,"revision":context.appraisal_policy_revision},"appraisedAt":appraised.appraised_at_ms(),"measurementSet":context.measurement_set,"evidence":context.evidence,"limitations":["The verifier and evidence are caller supplied model inputs."]},
        "generations":generations,"transitions":context.transitions,"limitations":limitations
    });
    if doc["appraisal"]["measurementSet"].is_null() {
        doc["appraisal"]
            .as_object_mut()
            .unwrap()
            .remove("measurementSet");
    }
    Ok(doc)
}

fn validate_generation(g: &GenerationInput) -> Result<(), ClaimError> {
    if !g.signer.valid() || g.id.is_empty() {
        return Err(ClaimError::InvalidContext(
            "empty generation or signer reference",
        ));
    }
    let (algorithm, hex) = g
        .digest
        .split_once(':')
        .ok_or(ClaimError::InvalidContext("malformed generation digest"))?;
    if !matches!(
        algorithm,
        "sha256" | "sha384" | "sha512" | "sha3-256" | "sha3-512"
    ) || hex.is_empty()
        || !hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(ClaimError::InvalidContext(
            "unsupported or malformed generation digest",
        ));
    }
    if !matches!(
        g.role,
        "active" | "trial" | "standby" | "fallback" | "recovery"
    ) {
        return Err(ClaimError::InvalidContext("invalid generation role"));
    }
    if g.artifact
        .is_some_and(|a| !matches!(a, "firmware" | "application" | "os"))
    {
        return Err(ClaimError::InvalidContext("invalid artifact type"));
    }
    if g.boot_evidence.iter().any(|r| !r.valid()) {
        return Err(ClaimError::InvalidContext("empty boot evidence reference"));
    }
    Ok(())
}
fn generation_json(g: &GenerationInput) -> Value {
    let mut v =
        json!({"id":g.id,"digest":g.digest.to_ascii_lowercase(),"signer":g.signer,"role":g.role});
    if let Some(artifact) = g.artifact {
        v["artifact"] = json!(artifact);
    }
    if !g.boot_evidence.is_empty() {
        v["bootEvidence"] = json!(g.boot_evidence);
    }
    v
}
fn validate_transitions(
    transitions: &[Value],
    appraised: &AppraisedBoot,
) -> Result<(), ClaimError> {
    let mut ids = BTreeSet::new();
    for t in transitions {
        let id = t
            .get("id")
            .and_then(Value::as_str)
            .ok_or(ClaimError::TransitionInconsistent)?;
        if !ids.insert(id) {
            return Err(ClaimError::TransitionInconsistent);
        }
        let from = t.get("from").ok_or(ClaimError::TransitionInconsistent)?;
        let to = t.get("to").ok_or(ClaimError::TransitionInconsistent)?;
        if from == to
            || t.get("base").and_then(Value::as_str)
                != from.get("generation").and_then(Value::as_str)
            || t.get("recordedAt")
                .and_then(Value::as_u64)
                .is_none_or(|x| x > appraised.observed_at_ms())
        {
            return Err(ClaimError::TransitionInconsistent);
        }
    }
    if let Some(last) = transitions
        .iter()
        .filter(|t| t.get("status").and_then(Value::as_str) == Some("verified"))
        .max_by_key(|t| t.get("recordedAt").and_then(Value::as_u64).unwrap_or(0))
    {
        let to = last.get("to").ok_or(ClaimError::TransitionInconsistent)?;
        let generation = to.get("generation").and_then(Value::as_str);
        let mode = to.get("mode").and_then(Value::as_str);
        let expected_mode = match appraised.mode() {
            BootMode::Protected => "protected",
            BootMode::Flexible => "flexible",
            BootMode::Development => "development",
            BootMode::Unknown => "unknown",
        };
        if generation != Some(appraised.generation_id()) || mode != Some(expected_mode) {
            return Err(ClaimError::TransitionInconsistent);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot_integrity::{AppraisalRequest, BootEvidence};
    use ed25519_dalek::{Signer, SigningKey};

    fn appraised(mode: BootMode) -> AppraisedBoot {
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
            mode,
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
        evidence
            .appraise(key.verifying_key().as_bytes(), &request)
            .unwrap()
    }
    fn reference(mesh: &str, id: &str) -> ClaimRef {
        ClaimRef {
            mesh: mesh.into(),
            id: id.into(),
        }
    }
    fn context(mode: BootMode) -> ClaimContext {
        let ev = reference("evidence", "measurement-1");
        ClaimContext {
            subject: reference("mesh", "node-1"),
            incarnation: "device-1".into(),
            profile_revision: "profile-1".into(),
            revocation_source: reference("trust", "revocations"),
            verifier: reference("model", "verifier"),
            appraisal_policy: reference("mesh", "policy"),
            appraisal_policy_revision: "1".into(),
            measurement_set: Some("model-set".into()),
            evidence: vec![ev.clone()],
            effective_controls: if mode == BootMode::Flexible {
                vec![(reference("mesh", "controls"), "1".into())]
            } else {
                vec![]
            },
            active: GenerationInput {
                id: "gen-A".into(),
                digest: format!("sha256:{}", "a".repeat(64)),
                signer: reference("trust", "signer"),
                role: "active",
                artifact: Some("os"),
                boot_evidence: vec![ev],
            },
            other_generations: vec![],
            transitions: vec![],
            limitations: vec!["Local model only.".into()],
        }
    }
    #[test]
    fn produces_claim_with_active_digest_and_explicit_model_limitations() {
        let claim = produce(
            &appraised(BootMode::Protected),
            &context(BootMode::Protected),
        )
        .unwrap();
        assert_eq!(claim["schema"], "org.ozma.boot-integrity-claim/1");
        assert_eq!(claim["observation"]["observedAt"], 10_000);
        assert_eq!(claim["appraisal"]["appraisedAt"], 11_000);
        assert_eq!(
            claim["generations"][0]["digest"],
            format!("sha256:{}", "a".repeat(64))
        );
        assert!(claim["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x.as_str().unwrap().contains("Model-only")));
    }
    #[test]
    fn rejects_generation_mismatch_uncovered_evidence_and_missing_flexible_controls() {
        let appraisal = appraised(BootMode::Protected);
        let mut ctx = context(BootMode::Protected);
        ctx.active.id = "trial".into();
        assert_eq!(
            produce(&appraisal, &ctx).unwrap_err(),
            ClaimError::ActiveGenerationMismatch
        );
        let mut ctx = context(BootMode::Protected);
        ctx.evidence.clear();
        assert_eq!(
            produce(&appraisal, &ctx).unwrap_err(),
            ClaimError::InvalidContext("appraisal evidence required")
        );
        let flex_appraisal = appraised(BootMode::Flexible);
        let mut ctx = context(BootMode::Flexible);
        ctx.effective_controls.clear();
        assert_eq!(
            produce(&flex_appraisal, &ctx).unwrap_err(),
            ClaimError::InvalidContext("flexible mode requires effective controls")
        );
    }
    #[test]
    fn rejects_verified_transition_to_a_different_claimed_state() {
        let appraisal = appraised(BootMode::Protected);
        let mut ctx = context(BootMode::Protected);
        ctx.transitions.push(json!({"id":"transition-1","from":{"mode":"development","generation":"gen-old"},"to":{"mode":"protected","generation":"other"},"base":"gen-old","recordedAt":10_500,"status":"verified"}));
        assert_eq!(
            produce(&appraisal, &ctx).unwrap_err(),
            ClaimError::TransitionInconsistent
        );
    }
}
