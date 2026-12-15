//! Signed QEMU app for the provisional 3B A/B settings continuity slice.
#![cfg_attr(not(feature = "qemu-smoke"), allow(dead_code))]

#[cfg(not(feature = "qemu-smoke"))]
compile_error!("qemu-3b-joined-settings-e2e requires the qemu-smoke feature");

use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use ed25519_dalek::{Signer, SigningKey};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::process;
use std::thread;
use std::time::Duration;

const SOCKET: &str = "/run/ozma/broker.sock";
const COMPLETION: &str = "/tmp/ozma-3b-joined-app-complete";
const FALLBACK_CLAIM: &str = "/tmp/ozma-3b-fallback-boot-claim.json";
const UPDATE_OUTCOME: &str = "/run/ozma/update-transaction-outcome.json";
const SETTING_KEY: &str = "update-state";
const REQUEST_ID: &str = "trial-r2";

fn main() {
    let mut args = std::env::args().skip(1);
    let scenario = args.next();
    let update_algorithm = args.next().unwrap_or_else(|| "ed25519-v1".into());
    let result = match scenario.as_deref() {
        Some("active") => run_active_or_fallback(&update_algorithm),
        Some("trial") => run_trial_lost_reply(),
        Some("recovery") => run_recovery_check(),
        Some("different-instance") => run_uncertain_replay_check("different-instance"),
        Some("continuity-disabled") => run_uncertain_replay_check("continuity-disabled"),
        _ => Err(invalid("expected active, trial, or recovery scenario")),
    };
    if let Err(error) = result {
        let _ = std::fs::write(COMPLETION, format!("failed:{error}"));
        eprintln!("ozma-3b-joined-app: {error}");
        process::exit(1);
    }
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}

fn run_active_or_fallback(update_algorithm: &str) -> io::Result<()> {
    verify_status()?;
    match settings_get() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let receipt = settings_put("seed-r1", "0x05", 0)?;
            check_receipt(&receipt, "seed-r1", 1)?;
            let setting = settings_get()?;
            check_setting(&setting, 1, "0x05")?;
            complete("seeded-r1")
        }
        Ok(setting) if setting.get("revision").and_then(Value::as_u64) == Some(2) => {
            check_setting(&setting, 2, "0x06")?;
            // The B trial request intentionally closed its socket without
            // reading the receipt. This exact retry must recover that receipt
            // under the same trusted app-instance continuity binding.
            let receipt = settings_put(REQUEST_ID, "0x06", 1)?;
            check_receipt(&receipt, REQUEST_ID, 2)?;
            let setting = settings_get()?;
            check_setting(&setting, 2, "0x06")?;
            run_generation_action()?;
            emit_fallback_boot_claim(update_algorithm)?;
            complete("fallback-replay-read-generation-ok")
        }
        Ok(_) => Err(invalid("fallback did not observe the trial value")),
        Err(error) => Err(error),
    }
}

fn emit_fallback_boot_claim(update_algorithm: &str) -> io::Result<()> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct OutcomeReport {
        report_version: u32,
        classification: String,
        qualification: String,
        journal_revision: u64,
        active_generation: String,
        active_artifact_sha256: String,
        trial_outcome: ozmad::update_transaction::TrialOutcomeAttestation,
    }
    // This report is written by the root Supervisor after it applies and
    // reopens the same UpdateTransaction journal used by the boot selector.
    let report: OutcomeReport =
        serde_json::from_slice(&std::fs::read(UPDATE_OUTCOME).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("Supervisor update outcome unavailable: {error}"),
            )
        })?)
        .map_err(|_| invalid("Supervisor update outcome report is invalid"))?;
    let outcome = &report.trial_outcome;
    match update_algorithm {
        "ed25519-v1" => {
            let update_key = SigningKey::from_bytes(&[0x6b; 32]);
            if outcome.signature_algorithm.is_some() {
                return Err(invalid(
                    "trial outcome algorithm differs from trusted app policy",
                ));
            }
            outcome
                .verify_with_pinned_key(update_key.verifying_key().as_bytes())
                .map_err(|_| invalid("Supervisor trial outcome signature is invalid"))?;
        }
        "ml-dsa-65-v1" => {
            if outcome.signature_algorithm.as_deref() != Some("ml-dsa-65-v1") {
                return Err(invalid(
                    "trial outcome algorithm differs from trusted app policy",
                ));
            }
            let outcome_key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[0x6b; 32])
                .map_err(|_| invalid("Supervisor trial outcome trust key is invalid"))?;
            outcome
                .verify_with_ml_dsa_key(outcome_key.public_key().as_ref())
                .map_err(|_| invalid("Supervisor trial outcome signature is invalid"))?;
        }
        _ => return Err(invalid("unsupported trusted trial outcome algorithm")),
    }
    if report.report_version != 1
        || report.classification != "development-only"
        || report.qualification != "none"
        || report.journal_revision < 3
        || report.active_generation != "active-A"
        || outcome.generation_id != "trial-B"
        || outcome.decision != ozmad::update_transaction::TrialOutcomeDecision::HealthRejected
        || outcome.artifact_sha256.len() != 64
        || report.active_artifact_sha256.len() != 64
    {
        return Err(invalid(
            "Supervisor update outcome does not describe this fallback",
        ));
    }
    let receipt_id = outcome.boot_attempt_id.clone();
    let digest_a = report.active_artifact_sha256.clone();
    let digest_b = outcome.artifact_sha256.clone();

    // Evidence identity, times, policy and authority remain synthetic. These
    // artifact digests and the rollback receipt come from the reopened
    // Supervisor journal report, not app-authored constants.
    let key = SigningKey::from_bytes(&[19; 32]);
    let mut evidence = ozmad::boot_integrity::BootEvidence {
        version: 1,
        subject_id: "node-3b-qemu".into(),
        boot_id: "fallback-boot-A".into(),
        authenticated_session_id: "synthetic-session-3b".into(),
        device_id: "device-3b-qemu".into(),
        observed_at_ms: 10_000,
        valid_until_ms: 20_000,
        revocation_checked_at_ms: 9_500,
        revocation_current: true,
        generation_id: report.active_generation.clone(),
        artifact_sha256: digest_a.clone(),
        measurement_digest: format!("{:x}", Sha256::digest(b"synthetic-fallback-measurement")),
        mode: ozmad::boot_integrity::BootMode::Protected,
        control_revision: "control-3b-test".into(),
        transition_receipt_id: receipt_id.clone(),
        signature_hex: String::new(),
    };
    evidence.signature_hex = key
        .sign(
            &evidence
                .signing_message()
                .map_err(|_| invalid("invalid synthetic evidence"))?,
        )
        .to_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let request = ozmad::boot_integrity::AppraisalRequest {
        now_ms: 11_000,
        max_observation_age_ms: 5_000,
        max_revocation_age_ms: 3_000,
        subject_id: evidence.subject_id.clone(),
        boot_id: evidence.boot_id.clone(),
        authenticated_session_id: evidence.authenticated_session_id.clone(),
        device_id: evidence.device_id.clone(),
        generation_id: report.active_generation.clone(),
        artifact_sha256: digest_a.clone(),
        measurement_digest: evidence.measurement_digest.clone(),
        control_revision: evidence.control_revision.clone(),
        transition_receipt_id: evidence.transition_receipt_id.clone(),
    };
    let appraisal = evidence
        .appraise(key.verifying_key().as_bytes(), &request)
        .map_err(|_| invalid("synthetic fallback evidence appraisal failed"))?;
    let evidence_ref = ozmad::boot_integrity_claim::ClaimRef {
        mesh: "test-evidence".into(),
        id: "fallback-A-measurement".into(),
    };
    let reference = |mesh: &str, id: &str| ozmad::boot_integrity_claim::ClaimRef {
        mesh: mesh.into(),
        id: id.into(),
    };
    let activation = json!({
        "id":"activation-A-B-test", "kind":"activation",
        "from":{"mode":"protected","generation":"active-A"},
        "to":{"mode":"protected","generation":"trial-B"}, "base":"active-A",
        "status":"applied", "recordedAt":9500,
        "requester":{"mesh":"test","id":"updater"},
        "approval":{"kind":"principal","ref":{"mesh":"test","id":"update-policy"}},
        "decision":{"mesh":"test","id":"decision-A-B"},
        "policies":[{"ref":{"mesh":"test","id":"control-3b-test"},"revision":"1"}],
        "receipts":[{"mesh":"test-receipts","id":"activation-A-B-receipt"}], "duties":[]
    });
    let rollback = json!({
        "id":"rollback-B-A-test", "kind":"rollback",
        "from":{"mode":"protected","generation":"trial-B"},
        "to":{"mode":"protected","generation":"active-A"}, "base":"trial-B",
        "status":"verified", "recordedAt":9999,
        "requester":{"mesh":"test","id":"node-3b-qemu"},
        "approval":{"kind":"principal","ref":{"mesh":"test","id":"rollback-policy"}},
        "decision":{"mesh":"test","id":"decision-B-A"},
        "policies":[{"ref":{"mesh":"test","id":"control-3b-test"},"revision":"1"}],
        "receipts":[{"mesh":"test-receipts","id":receipt_id}], "duties":[],
        "rollbackReason":"synthetic trial health rejection"
    });
    let claim = ozmad::boot_integrity_claim::produce(&appraisal, &ozmad::boot_integrity_claim::ClaimContext {
        subject: reference("test-mesh", "node-3b-qemu"),
        incarnation: "device-3b-qemu".into(), profile_revision: "test-profile-1".into(),
        revocation_source: reference("test-authority", "test-revocations"),
        verifier: reference("model-only", "test-key-verifier"),
        appraisal_policy: reference("test-mesh", "test-boot-policy"),
        appraisal_policy_revision: "1".into(), measurement_set: Some("synthetic-fallback-set".into()),
        evidence: vec![evidence_ref.clone()], effective_controls: vec![],
        active: ozmad::boot_integrity_claim::GenerationInput {
            id: "active-A".into(), digest: format!("sha256:{digest_a}"),
            signer: reference("test-authority", "test-generation-key"), role: "active",
            artifact: Some("os"), boot_evidence: vec![evidence_ref],
        },
        other_generations: vec![ozmad::boot_integrity_claim::GenerationInput {
            id: "trial-B".into(), digest: format!("sha256:{digest_b}"),
            signer: reference("test-authority", "test-generation-key"), role: "standby",
            artifact: Some("os"), boot_evidence: vec![],
        }],
        transitions: vec![activation, rollback],
        limitations: vec!["Test-signed synthetic evidence and caller-supplied transition claims; no independent appraisal or production authority.".into()],
    }).map_err(|_| invalid("cannot produce synthetic SDK claim"))?;
    let bytes =
        serde_json::to_vec(&claim).map_err(|_| invalid("cannot encode synthetic boot claim"))?;
    std::fs::write(FALLBACK_CLAIM, bytes)?;
    Ok(())
}

fn run_trial_lost_reply() -> io::Result<()> {
    verify_status()?;
    let current = settings_get()?;
    check_setting(&current, 1, "0x05")?;
    let request = json!({
        "protocol_version": 1,
        "request_id": REQUEST_ID,
        "operation": "settings_put",
        "payload": {
            "key": SETTING_KEY,
            "value": "0x06",
            "expected_revision": 1
        }
    });
    let bytes = serde_json::to_vec(&request).map_err(|_| invalid("cannot encode request"))?;
    let mut stream = connect_with_retry()?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)?;
    stream.flush()?;
    // Drop the channel before reading any response, modeling a lost reply.
    drop(stream);
    complete("trial-request-sent-reply-not-read")?;
    println!("ozma-3b-joined-app: trial settings request sent; reply deliberately not read");
    // Keep the guest alive briefly so the broker can commit before the
    // harness interrupts this counted trial boot.
    thread::sleep(Duration::from_secs(2));
    Ok(())
}

fn run_recovery_check() -> io::Result<()> {
    verify_status()?;
    let setting = settings_get()?;
    check_setting(&setting, 2, "0x06")?;
    complete("recovery-value-ok")
}

fn run_uncertain_replay_check(scenario: &str) -> io::Result<()> {
    verify_status()?;
    match settings_put(REQUEST_ID, "0x06", 1) {
        Err(error) if error.to_string().contains("uncertain") => {
            complete(&format!("{scenario}-replay-outcome-uncertain"))
        }
        Err(error) => Err(invalid(&format!(
            "{scenario} replay returned the wrong failure: {error}"
        ))),
        Ok(_) => Err(invalid(&format!(
            "{scenario} replay unexpectedly returned a receipt"
        ))),
    }
}

fn verify_status() -> io::Result<()> {
    let status = exchange(
        "app-status-read",
        "status_read",
        json!({"profile":"org.ozma.indicators/1"}),
    )?;
    if status.get("profile").and_then(Value::as_str) != Some("org.ozma.indicators/1")
        || status.get("generation").and_then(Value::as_u64) != Some(4)
        || status.get("sequence").and_then(Value::as_u64) != Some(9)
        || status.pointer("/flags/online").and_then(Value::as_bool) != Some(true)
        || status.pointer("/flags/muted").and_then(Value::as_bool) != Some(false)
    {
        return Err(invalid(
            "status read did not match the pinned smoke snapshot",
        ));
    }
    Ok(())
}

fn settings_get() -> io::Result<Value> {
    exchange(
        "app-settings-get",
        "settings_get",
        json!({"key":SETTING_KEY}),
    )
}

fn settings_put(request_id: &str, value: &str, expected_revision: u64) -> io::Result<Value> {
    exchange(
        request_id,
        "settings_put",
        json!({"key":SETTING_KEY,"value":value,"expected_revision":expected_revision}),
    )
}

fn run_generation_action() -> io::Result<()> {
    let reconcile = exchange(
        "app-reconcile",
        "generation_management_reconcile",
        json!({"requestId":"qemu-3b-reconcile","expectedGeneration":4,"planRevision":"plan-3b-qemu"}),
    )?;
    check_generation_receipt(&reconcile, "qemu-3b-reconcile", 5, "cutover")?;
    let inspected = exchange(
        "app-inspect-reconcile",
        "generation_management_inspect",
        json!({"requestId":"qemu-3b-reconcile"}),
    )?;
    if inspected != reconcile {
        return Err(invalid(
            "generation inspect did not replay the reconcile receipt",
        ));
    }
    Ok(())
}

fn check_setting(value: &Value, revision: u64, expected: &str) -> io::Result<()> {
    if value.get("revision").and_then(Value::as_u64) != Some(revision)
        || value.get("value").and_then(Value::as_str) != Some(expected)
    {
        return Err(invalid("private settings value/revision mismatch"));
    }
    Ok(())
}

fn check_receipt(value: &Value, request_id: &str, revision: u64) -> io::Result<()> {
    if value.get("request_id").and_then(Value::as_str) != Some(request_id)
        || value.get("revision").and_then(Value::as_u64) != Some(revision)
    {
        return Err(invalid("private-settings receipt mismatch"));
    }
    Ok(())
}

fn check_generation_receipt(
    value: &Value,
    request_id: &str,
    generation: u64,
    state: &str,
) -> io::Result<()> {
    if value.get("request_id").and_then(Value::as_str) != Some(request_id)
        || value.get("generation").and_then(Value::as_u64) != Some(generation)
        || value.get("state").and_then(Value::as_str) != Some(state)
    {
        return Err(invalid("generation-management receipt mismatch"));
    }
    Ok(())
}

fn complete(marker: &str) -> io::Result<()> {
    std::fs::write(COMPLETION, marker)?;
    println!("ozma-3b-joined-app: phase={marker}");
    Ok(())
}

fn exchange(request_id: &str, operation: &str, payload: Value) -> io::Result<Value> {
    let request = json!({"protocol_version":1,"request_id":request_id,"operation":operation,"payload":payload});
    let bytes =
        serde_json::to_vec(&request).map_err(|_| invalid("cannot encode broker request"))?;
    let mut stream = connect_with_retry()?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)?;
    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix)?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length == 0 || length > 64 * 1024 {
        return Err(invalid("invalid broker response length"));
    }
    let mut response = vec![0; length];
    stream.read_exact(&mut response)?;
    let response: Value =
        serde_json::from_slice(&response).map_err(|_| invalid("invalid broker response"))?;
    if response.get("request_id").and_then(Value::as_str) != Some(request_id) {
        return Err(invalid("broker response request ID mismatch"));
    }
    match response.pointer("/result/Ok") {
        Some(value) => Ok(value.clone()),
        None => {
            let detail = response
                .pointer("/result/Err")
                .unwrap_or(&Value::Null)
                .to_string();
            let normalized = detail.to_ascii_lowercase();
            let kind = if normalized.contains("not_found") || normalized.contains("notfound") {
                io::ErrorKind::NotFound
            } else if normalized.contains("uncertain") {
                io::ErrorKind::Other
            } else {
                io::ErrorKind::PermissionDenied
            };
            Err(io::Error::new(
                kind,
                format!("broker denied {operation}: {detail}"),
            ))
        }
    }
}

fn connect_with_retry() -> io::Result<UnixStream> {
    let mut last_error = None;
    for _ in 0..80 {
        match UnixStream::connect(SOCKET) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
        thread::sleep(Duration::from_millis(250));
    }
    Err(last_error.unwrap_or_else(|| invalid("broker socket unavailable")))
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}
