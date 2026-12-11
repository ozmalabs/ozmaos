//! Provisional guest probe for mapping bootstrap, signed evidence appraisal,
//! and forced-kernel fail-closed behavior. All authority and channel inputs
//! are synthetic; this does not qualify transport or appraisal provenance.
#![cfg_attr(not(feature = "qemu-smoke"), allow(dead_code))]

#[cfg(not(feature = "qemu-smoke"))]
compile_error!("qemu-0d-0e-2b-guest-e2e requires qemu-smoke");

use ed25519_dalek::{Signer, SigningKey};
use ozmad::boot_integrity::{AppraisalRequest, BootEvidence, BootMode};
use ozmad::boot_integrity_claim::{self, ClaimContext, ClaimRef, GenerationInput};
use ozmad::broker::{BrokerFault, BrokerRequest, Operation, RequestHandler, StrictJson};
use ozmad::mapping_bootstrap::{ChannelContext, ProfileKey, Responder};
use ozmad::mapping_bootstrap_broker::{MappingBootstrapBrokerService, MappingBootstrapPolicy};
use serde_json::{json, Value};

const MAPPING_CAPABILITY: &str = "org.ozma.mapping.bootstrap";

#[derive(Clone)]
struct SyntheticContext {
    attachment: &'static str,
    caller: &'static str,
    granted: bool,
}

fn channel(context: &SyntheticContext) -> ChannelContext {
    ChannelContext {
        fresh: true,
        authenticated: true,
        ordered: true,
        reliable: true,
        bidirectional: true,
        attachment: context.attachment.into(),
        service_instance: "test-status-service".into(),
        caller_scope: context.caller.into(),
    }
}

struct SyntheticPolicy {
    selected: ProfileKey,
}

impl MappingBootstrapPolicy<SyntheticContext> for SyntheticPolicy {
    fn granted_capabilities(&self, context: &SyntheticContext) -> &[String] {
        if context.granted {
            // Static lifetime avoids allocating policy data from the request.
            static GRANTS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
            GRANTS.get_or_init(|| vec![MAPPING_CAPABILITY.into()])
        } else {
            &[]
        }
    }

    fn channel_context(&self, context: &SyntheticContext) -> Result<ChannelContext, BrokerFault> {
        Ok(channel(context))
    }

    fn profile_offer(
        &self,
        _: &SyntheticContext,
    ) -> Result<(Vec<ProfileKey>, ProfileKey), BrokerFault> {
        Ok((vec![self.selected], self.selected))
    }

    fn now_ms(&self, _: &SyntheticContext) -> Result<u64, BrokerFault> {
        Ok(1_000)
    }
}

fn bootstrap_request(id: &str, record: Option<Vec<u8>>) -> BrokerRequest {
    BrokerRequest {
        protocol_version: 1,
        request_id: id.into(),
        operation: Operation::MappingBootstrap,
        payload: StrictJson(json!({"record":record})),
    }
}

fn bytes_field(value: &Value) -> Result<Vec<u8>, String> {
    serde_json::from_value(value.get("record").cloned().ok_or("missing record")?)
        .map_err(|_| "invalid record bytes".into())
}

fn run_mapping_bootstrap() -> Result<(), String> {
    let selected = ProfileKey::from_descriptor_octets(b"test-profile-v1");
    let policy = SyntheticPolicy { selected };
    let context = SyntheticContext {
        attachment: "synthetic-attachment-1",
        caller: "synthetic-caller-1",
        granted: true,
    };
    let mut denied = MappingBootstrapBrokerService::new(SyntheticPolicy { selected });
    if denied.handle(
        &SyntheticContext {
            granted: false,
            ..context.clone()
        },
        &bootstrap_request("denied-start", None),
    ) != Err(BrokerFault::Denied)
    {
        return Err("mapping capability denial did not fail closed".into());
    }

    let mut service = MappingBootstrapBrokerService::new(policy);
    let offer = service
        .handle(&context, &bootstrap_request("offer", None))
        .map_err(|fault| format!("mapping offer failed: {fault:?}"))?;
    let mut peer = Responder::new(channel(&context), [selected])
        .map_err(|error| format!("synthetic responder failed: {error:?}"))?;
    let select = peer
        .receive(&bytes_field(&offer)?)
        .map_err(|error| format!("synthetic selection failed: {error:?}"))?;
    let changed_binding = SyntheticContext {
        caller: "wrong-caller",
        ..context.clone()
    };
    if service.handle(
        &changed_binding,
        &bootstrap_request("wrong-binding", Some(select.clone())),
    ) != Err(BrokerFault::Denied)
    {
        return Err("mapping wrong binding was not denied".into());
    }
    let confirm = service
        .handle(&context, &bootstrap_request("select", Some(select)))
        .map_err(|fault| format!("mapping select failed: {fault:?}"))?;
    let ready = peer
        .receive(&bytes_field(&confirm)?)
        .map_err(|error| format!("synthetic confirmation failed: {error:?}"))?;
    peer.ready_sent()
        .map_err(|error| format!("synthetic ready send failed: {error:?}"))?;
    let completed = service
        .handle(&context, &bootstrap_request("ready", Some(ready)))
        .map_err(|fault| format!("mapping ready failed: {fault:?}"))?;
    if completed.get("ready") != Some(&Value::Bool(true)) || !peer.payload_ready() {
        return Err("mapping bootstrap did not reach local ready state".into());
    }
    println!("guest-marker=mapping-bootstrap-synthetic-channel-ready");
    println!("guest-marker=mapping-bootstrap-wrong-binding-denied");
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn reference(mesh: &str, id: &str) -> ClaimRef {
    ClaimRef {
        mesh: mesh.into(),
        id: id.into(),
    }
}

fn run_signed_test_appraisal() -> Result<(), String> {
    let signer = SigningKey::from_bytes(&[0x37; 32]);
    let mut evidence = BootEvidence {
        version: 1,
        subject_id: "test-node".into(),
        boot_id: "test-boot-1".into(),
        authenticated_session_id: "test-session-1".into(),
        device_id: "test-device".into(),
        observed_at_ms: 10_000,
        valid_until_ms: 20_000,
        revocation_checked_at_ms: 9_500,
        revocation_current: true,
        generation_id: "test-generation-A".into(),
        artifact_sha256: "a".repeat(64),
        measurement_digest: "b".repeat(64),
        mode: BootMode::Development,
        control_revision: "test-control-1".into(),
        transition_receipt_id: "test-transition-1".into(),
        signature_hex: String::new(),
    };
    evidence.signature_hex = hex(&signer
        .sign(
            &evidence
                .signing_message()
                .map_err(|error| error.to_string())?,
        )
        .to_bytes());
    let request = AppraisalRequest {
        now_ms: 11_000,
        max_observation_age_ms: 5_000,
        max_revocation_age_ms: 3_000,
        subject_id: evidence.subject_id.clone(),
        boot_id: evidence.boot_id.clone(),
        authenticated_session_id: evidence.authenticated_session_id.clone(),
        device_id: evidence.device_id.clone(),
        generation_id: evidence.generation_id.clone(),
        artifact_sha256: evidence.artifact_sha256.clone(),
        measurement_digest: evidence.measurement_digest.clone(),
        control_revision: evidence.control_revision.clone(),
        transition_receipt_id: evidence.transition_receipt_id.clone(),
    };
    let appraised = evidence
        .appraise(signer.verifying_key().as_bytes(), &request)
        .map_err(|error| format!("test evidence appraisal failed: {error}"))?;
    let reference_evidence = reference("test-evidence", "measurement-1");
    let claim = boot_integrity_claim::produce(
        &appraised,
        &ClaimContext {
            subject: reference("test-mesh", "test-node"),
            incarnation: "test-device".into(),
            profile_revision: "test-profile-revision-1".into(),
            revocation_source: reference("test-trust", "synthetic-revocations"),
            verifier: reference("test-model", "test-verifier"),
            appraisal_policy: reference("test-mesh", "test-policy"),
            appraisal_policy_revision: "1".into(),
            measurement_set: Some("synthetic-measurement-set".into()),
            evidence: vec![reference_evidence.clone()],
            effective_controls: vec![],
            active: GenerationInput {
                id: "test-generation-A".into(),
                digest: format!("sha256:{}", "a".repeat(64)),
                signer: reference("test-trust", "test-image-signer"),
                role: "active",
                artifact: Some("os"),
                boot_evidence: vec![reference_evidence],
            },
            other_generations: vec![],
            transitions: vec![],
            limitations: vec![
                "Test-only signed fixture; no independent boot evidence source.".into(),
            ],
        },
    )
    .map_err(|error| format!("claim production failed: {error}"))?;
    if claim["claim"]["status"] != "appraised"
        || claim["claim"]["mode"] != "development"
        || !claim["limitations"].is_array()
    {
        return Err("test appraisal claim shape/limitations mismatch".into());
    }
    println!("guest-marker=signed-test-evidence-appraised-claim-emitted");
    Ok(())
}

fn run_forced_kernel_denials() -> Result<(), String> {
    ozmad::forced_kernel_status::qemu_smoke_denial_probes()
        .map_err(|error| format!("forced-kernel denial probe failed: {error}"))?;
    println!("guest-marker=forced-kernel-unavailable-empty-no-fallback");
    println!("guest-marker=forced-kernel-wrong-binding-denied-zero-effects");
    println!("guest-marker=broker-status-read-backend-unavailable-empty-no-provider-fallback");
    println!("guest-marker=runtime-forced-handler-adapter-fail-closed");
    Ok(())
}

fn main() {
    let result = run_mapping_bootstrap()
        .and_then(|()| run_signed_test_appraisal())
        .and_then(|()| run_forced_kernel_denials());
    match result {
        Ok(()) => {
            println!("guest-result=passed qualification=none");
        }
        Err(error) => {
            eprintln!("guest-result=failed detail={error}");
            std::process::exit(1);
        }
    }
}
