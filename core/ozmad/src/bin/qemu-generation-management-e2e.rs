//! Signed development app for local GenerationManager broker smoke coverage.
#![cfg_attr(not(feature = "qemu-smoke"), allow(dead_code))]

#[cfg(not(feature = "qemu-smoke"))]
compile_error!("qemu-generation-management-e2e requires the qemu-smoke feature");

use serde_json::{json, Value};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::process;
use std::thread;
use std::time::Duration;

const SOCKET: &str = "/run/ozma/broker.sock";

fn main() {
    let result = match std::env::args().nth(1).as_deref() {
        Some("enabled") => run_enabled(),
        Some("missing") => run_missing_config(),
        _ => Err(invalid("expected enabled or missing scenario")),
    };
    if let Err(error) = result {
        let _ = std::fs::write("/tmp/generation-management-failed", error.to_string());
        eprintln!("ozma-generation-e2e: {error}");
        process::exit(1);
    }
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}

fn run_enabled() -> io::Result<()> {
    verify_status_and_settings()?;
    let reconcile = json!({
        "requestId": "qemu-reconcile-1",
        "expectedGeneration": 4,
        "planRevision": "plan-qemu"
    });
    let first = exchange(
        "app-reconcile",
        "generation_management_reconcile",
        reconcile.clone(),
    )?;
    check_receipt(&first, "qemu-reconcile-1", 5, "cutover")?;
    let inspected = exchange(
        "app-inspect-reconcile",
        "generation_management_inspect",
        json!({"requestId":"qemu-reconcile-1"}),
    )?;
    if inspected != first {
        return Err(invalid(
            "inspect did not return the committed reconcile receipt",
        ));
    }
    let replay = exchange(
        "app-reconcile",
        "generation_management_reconcile",
        reconcile,
    )?;
    if replay != first {
        return Err(invalid("exact reconcile replay changed its receipt"));
    }
    expect_denied(
        "app-disposition-injection",
        "generation_management_reconcile",
        json!({
            "requestId":"qemu-injected-disposition",
            "expectedGeneration":5,
            "planRevision":"plan-qemu",
            "disposition":"uncertain"
        }),
    )?;
    let release = exchange(
        "app-release",
        "generation_management_release",
        json!({"requestId":"qemu-release-1","expectedGeneration":5}),
    )?;
    check_receipt(&release, "qemu-release-1", 6, "released")?;
    let release_inspect = exchange(
        "app-inspect-release",
        "generation_management_inspect",
        json!({"requestId":"qemu-release-1"}),
    )?;
    if release_inspect != release {
        return Err(invalid(
            "inspect did not return the committed release receipt",
        ));
    }
    std::fs::write("/tmp/generation-management-passed", b"enabled")?;
    println!("ozma-generation-e2e: reconcile, inspect, exact replay, release, and root-policy disposition passed");
    Ok(())
}

fn run_missing_config() -> io::Result<()> {
    verify_status_and_settings()?;
    expect_denied(
        "app-generation-config-absent",
        "generation_management_reconcile",
        json!({
            "requestId":"qemu-no-config",
            "expectedGeneration":4,
            "planRevision":"plan-qemu"
        }),
    )?;
    std::fs::write("/tmp/generation-management-passed", b"missing")?;
    println!("ozma-generation-e2e: generation routes denied without opt-in config");
    Ok(())
}

fn verify_status_and_settings() -> io::Result<()> {
    let status = exchange(
        "app-status-read",
        "status_read",
        json!({"profile":"org.ozma.indicators/1"}),
    )?;
    if status.get("profile").and_then(Value::as_str) != Some("org.ozma.indicators/1")
        || status.get("generation").and_then(Value::as_u64) != Some(4)
        || status.get("sequence").and_then(Value::as_u64) != Some(9)
        || status
            .get("captured_at_ms")
            .and_then(Value::as_u64)
            .is_none()
        || status.pointer("/flags/online").and_then(Value::as_bool) != Some(true)
        || status.pointer("/flags/muted").and_then(Value::as_bool) != Some(false)
        || status.pointer("/flags/charging").and_then(Value::as_bool) != Some(true)
    {
        return Err(invalid("status read did not return the expected snapshot"));
    }

    let put = exchange(
        "app-settings-put",
        "settings_put",
        json!({"key":"joined-smoke","value":"settings-roundtrip","expected_revision":0}),
    )?;
    if put.get("revision").and_then(Value::as_u64) != Some(1) {
        return Err(invalid("private settings put did not commit revision 1"));
    }
    let got = exchange(
        "app-settings-get",
        "settings_get",
        json!({"key":"joined-smoke"}),
    )?;
    if got.get("revision").and_then(Value::as_u64) != Some(1)
        || got.get("value").and_then(Value::as_str) != Some("settings-roundtrip")
    {
        return Err(invalid(
            "private settings read did not return the committed value",
        ));
    }
    Ok(())
}

fn check_receipt(value: &Value, request_id: &str, generation: u64, state: &str) -> io::Result<()> {
    if value.get("request_id").and_then(Value::as_str) != Some(request_id)
        || value.get("generation").and_then(Value::as_u64) != Some(generation)
        || value.get("state").and_then(Value::as_str) != Some(state)
    {
        return Err(invalid(
            "generation-management receipt fields did not match",
        ));
    }
    Ok(())
}

fn expect_denied(request_id: &str, operation: &str, payload: Value) -> io::Result<()> {
    match exchange(request_id, operation, payload) {
        Err(error) if error.to_string().contains("denied") => Ok(()),
        Err(error) => Err(invalid_owned(format!("unexpected denial: {error}"))),
        Ok(_) => Err(invalid_owned(
            "generation-management request unexpectedly succeeded",
        )),
    }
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
        None => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "broker denied {operation}: {}",
                response.pointer("/result/Err").unwrap_or(&Value::Null)
            ),
        )),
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

fn invalid_owned(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}
