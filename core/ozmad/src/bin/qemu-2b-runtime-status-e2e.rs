//! Development QEMU probe for the real forced-kernel QUIC StatusRead source.
//!
//! The RuntimeContext below is a synthetic host-authorized session fixture. It
//! exercises runtime handler/source composition, not host app authentication.

use ozmad::app_session::AppSessionContext;
use ozmad::broker::{BrokerRequest, Operation, RequestHandler, StrictJson, PROTOCOL_VERSION};
use ozmad::broker_runtime::{load_development_kernel_status_components, RuntimeContext};
use ozmad::forced_kernel_status_broker::ForcedKernelStatusBrokerService;
use serde_json::{json, Value};
use std::path::Path;

fn main() {
    if let Err(error) = run() {
        eprintln!("runtime_status_error={error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let policy_path = std::env::var_os("OZMA_2B_STATUS_POLICY")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| "/etc/ozma/kernel-quic-status.json".into());
    if !Path::new(&policy_path).is_file() {
        return Err("root-owned development policy is missing".into());
    }
    let (policy, source) =
        load_development_kernel_status_components(policy_path, unsafe { libc::geteuid() })
            .map_err(|fault| format!("component load failed: {fault:?}"))?;
    let mut handler = ForcedKernelStatusBrokerService::with_source(policy, source, 30_000)
        .map_err(|fault| format!("handler construction failed: {fault:?}"))?;
    let context = RuntimeContext::App(Box::new(AppSessionContext {
        app_instance: "dashboard-development-instance".into(),
        session: "dashboard-development-session".into(),
        owner: "development-host-authority-fixture".into(),
        artifact_sha256: Some("a".repeat(64)),
        session_log_limits: None,
        settings: None,
    }));
    let request = BrokerRequest {
        protocol_version: PROTOCOL_VERSION,
        request_id: "qemu-2b-runtime-status".into(),
        operation: Operation::StatusRead,
        payload: StrictJson(json!({ "profile": "org.ozma.indicators/1" })),
    };
    let response = handler
        .handle(&context, &request)
        .map_err(|fault| format!("StatusRead failed: {fault:?}"))?;
    validate_response(&response)?;
    println!("runtime-forced-kernel-handler=development-only");
    println!("runtime-kernel-quic-status-read=passed");
    println!("runtime-kernel-quic-status-response={}", response);
    println!("runtime-kernel-quic-status-effects={:?}", handler.effects());
    println!("runtime-context=synthetic-host-authorized-fixture");
    println!("guest-result=passed qualification=none");
    Ok(())
}

fn validate_response(response: &Value) -> Result<(), String> {
    if response.get("profile").and_then(Value::as_str) != Some("org.ozma.indicators/1")
        || response
            .get("generation")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            == 0
        || response
            .get("sequence")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            == 0
        || response
            .get("flags")
            .and_then(|flags| flags.get("online"))
            .and_then(Value::as_bool)
            != Some(true)
    {
        return Err("StatusRead response did not match the bounded fixture".into());
    }
    Ok(())
}
