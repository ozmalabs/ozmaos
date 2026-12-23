//! Development QEMU probe for the real forced-kernel QUIC StatusRead source.
//!
//! The RuntimeContext below is a synthetic host-authorized session fixture. It
//! exercises runtime handler/source composition, not host app authentication.

use ozmad::app_session::AppSessionContext;
use ozmad::broker::{BrokerRequest, Operation, RequestHandler, StrictJson, PROTOCOL_VERSION};
use ozmad::broker_runtime::{
    load_development_kernel_status_components, run_development_status_push, RuntimeContext,
};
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
        load_development_kernel_status_components(&policy_path, unsafe { libc::geteuid() })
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
    if std::env::var("OZMA_STATUS_PUSH").as_deref() == Ok("1") {
        let app = match &context {
            RuntimeContext::App(app) => app.as_ref(),
            _ => unreachable!(),
        };
        let mut last = None;
        let mut count = 0;
        let revoke = std::env::var("OZMA_STATUS_REVOKE_AFTER_PUSH").as_deref() == Ok("1");
        let result = run_development_status_push(
            &policy_path,
            unsafe { libc::geteuid() },
            app,
            |snapshot| {
                let cursor = (snapshot.generation, snapshot.sequence);
                if last.is_some_and(|old| cursor <= old) {
                    return Err(ozmad::broker::BrokerFault::Denied);
                }
                last = Some(cursor);
                count += 1;
                println!("dashboard delivery {}:{}", cursor.0, cursor.1);
                if revoke && count == 2 {
                    if policy_path != Path::new("/etc/ozma/kernel-quic-status.json") {
                        return Err(ozmad::broker::BrokerFault::Denied);
                    }
                    std::fs::rename("/fixture-status-revoked", &policy_path)
                        .map_err(|_| ozmad::broker::BrokerFault::Unavailable)?;
                }
                Ok(())
            },
        );
        if revoke
            && count == 2
            && matches!(result, Err(ozmad::broker::BrokerFault::BackendUnavailable))
        {
            println!("push cancelled after revocation");
            return Ok(());
        }
        result.map_err(|fault| format!("StatusPush failed: {fault:?}"))?;
        if count != 3 {
            return Err("push did not deliver exactly three snapshots".into());
        }
        println!("runtime-kernel-quic-status-push=passed");
        return Ok(());
    }
    let request = BrokerRequest {
        protocol_version: PROTOCOL_VERSION,
        request_id: "qemu-2b-runtime-status".into(),
        operation: Operation::StatusRead,
        payload: StrictJson(json!({ "profile": "org.ozma.indicators/1" })),
    };
    let subscription = std::env::var("OZMA_STATUS_SUBSCRIPTION").as_deref() == Ok("1");
    let mut last = None;
    let mut response = Value::Null;
    for index in 0..if subscription { 3 } else { 1 } {
        let mut next = request.clone();
        if subscription {
            next.request_id = format!("dashboard-read-{index}");
        }
        response = handler
            .handle(&context, &next)
            .map_err(|fault| format!("StatusRead failed: {fault:?}"))?;
        validate_response(&response)?;
        let cursor = (
            response["generation"].as_u64().unwrap(),
            response["sequence"].as_u64().unwrap(),
        );
        if last.is_some_and(|previous| cursor <= previous) {
            return Err("stale status cursor".into());
        }
        last = Some(cursor);
        if subscription {
            println!("dashboard delivery {}:{}", cursor.0, cursor.1);
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }
    if subscription {
        // Replace only the explicitly selected disposable guest policy.
        if policy_path != std::path::Path::new("/etc/ozma/kernel-quic-status.json")
            || !Path::new("/fixture-status-revoked").is_file()
        {
            return Err("missing guest revocation fixture".into());
        }
        std::fs::rename("/fixture-status-revoked", &policy_path).map_err(|e| e.to_string())?;
        let before = handler.effects().status_payloads_delivered;
        if before != 3
            || handler.handle(&context, &request).is_ok()
            || handler.effects().status_payloads_delivered != before
        {
            return Err("revoked subscription delivered status".into());
        }
        println!("subscription cancelled after revocation");
    }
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
