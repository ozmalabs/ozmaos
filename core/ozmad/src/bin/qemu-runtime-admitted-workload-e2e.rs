//! Development app that exercises the authenticated admitted-workload broker
//! routes in QEMU. The backend child mode reuses this signed executable so the
//! requested workload digest is always the digest bound to the app session.
#[cfg(not(feature = "qemu-smoke"))]
compile_error!("qemu-runtime-admitted-workload-e2e requires the qemu-smoke feature");

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::process;
use std::thread;
use std::time::Duration;

const SOCKET: &str = "/run/ozma/broker.sock";
const MARKER: &str = "/tmp/ozma-admitted-workload-result";
const MAX_FRAME_BYTES: usize = 64 * 1024;
const WORKLOAD_ID: &str = "app.workload.e2e";
const CONFLICT_WORKLOAD_ID: &str = "app.workload.e2e.conflict";

fn main() {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    if arguments.as_slice() == ["--workload-child"] {
        loop {
            thread::sleep(Duration::from_secs(60));
        }
    }
    let expect_denied = arguments.as_slice() == ["--expect-denied"];
    if arguments.len() > usize::from(expect_denied) {
        fail("invalid app mode");
    }
    let result = if expect_denied {
        run_negative()
    } else {
        run_positive()
    };
    if let Err(error) = result {
        let _ = std::fs::write(MARKER, format!("error:{error}\n"));
        eprintln!("ozma-admitted-workload-e2e: {error}");
        process::exit(1);
    }
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}

fn run_negative() -> io::Result<()> {
    health()?;
    let digest = executable_digest()?;
    let error = exchange(
        "workload-negative-submit",
        "workload_submit",
        submit_payload(&digest, WORKLOAD_ID, 0),
    )
    .expect_err("workload submit must be denied without backend/admission config");
    if error.kind() != io::ErrorKind::PermissionDenied
        || !error.to_string().contains("broker rejected request")
    {
        return Err(error);
    }
    std::fs::write(MARKER, b"capability-denied\n")?;
    Ok(())
}

fn run_positive() -> io::Result<()> {
    health()?;
    let digest = executable_digest()?;
    let mut forged_scope = submit_payload(&digest, WORKLOAD_ID, 0)
        .as_object()
        .cloned()
        .ok_or_else(|| invalid("submit payload is not an object"))?;
    forged_scope.insert("owner".into(), json!("owner:attacker"));
    forged_scope.insert("accounting_pool_id".into(), json!("attacker-pool"));
    forged_scope.insert("volume_id".into(), json!("attacker-volume"));
    let forged_error = exchange(
        "workload-forged-storage-scope",
        "workload_submit",
        Value::Object(forged_scope),
    )
    .expect_err("request-supplied owner and storage scope must be rejected");
    if !forged_error.to_string().contains("invalid_request") {
        return Err(invalid(
            "forged owner or storage scope did not fail as invalid request",
        ));
    }

    let submitted = exchange(
        "workload-submit",
        "workload_submit",
        submit_payload(&digest, WORKLOAD_ID, 0),
    )
    .map_err(|error| invalid_owned(format!("initial workload submit failed: {error}")))?;
    if submitted["admission"]["disposition"]["kind"] != "granted"
        || submitted["workload"]["disposition"] != "desired_committed"
        || submitted["workload"]["workload_revision"] != 1
        || submitted["admission"]["disposition"]["value"]["claims"]["storage_bytes"]["units"]
            != 4096
        || submitted["admission"]["disposition"]["value"]["claims"]["storage_bytes"]
            ["minimum_enforcement"]
            != "observe_only"
        || submitted["admission"]["disposition"]["value"]["storage"]["accounting_pool_id"]
            != "qemu-pool"
        || submitted["admission"]["disposition"]["value"]["storage"]["volume_id"]
            != "qemu-exclusive-volume"
    {
        return Err(invalid(
            "submit did not commit the root-configured observe-only storage claim",
        ));
    }

    let observed = exchange(
        "workload-get",
        "workload_get",
        json!({"workload_id": WORKLOAD_ID}),
    )
    .map_err(|error| invalid_owned(format!("initial workload get failed: {error}")))?;
    if observed["desired"]["phase"] != "running"
        || observed["observed"]["phase"] != "running"
        || observed["observed"]["applied_revision"] != 1
    {
        return Err(invalid("get did not observe the started workload"));
    }

    let conflict = exchange(
        "workload-submit-exclusive-conflict",
        "workload_submit",
        submit_payload(&digest, CONFLICT_WORKLOAD_ID, 1),
    );
    match conflict {
        Err(error) if error.to_string().contains("denied") => {}
        Err(error) => {
            return Err(invalid_owned(format!(
                "conflicting exclusive storage claim had unexpected failure: {error}"
            )))
        }
        Ok(_) => {
            return Err(invalid(
                "conflicting exclusive storage claim was unexpectedly admitted",
            ))
        }
    }
    let absent_conflict = exchange(
        "workload-get-conflict-before-reclaim",
        "workload_get",
        json!({"workload_id": CONFLICT_WORKLOAD_ID}),
    );
    if absent_conflict.is_ok()
        || !absent_conflict
            .expect_err("denied conflicting workload must remain absent")
            .to_string()
            .contains("not_found")
    {
        return Err(invalid(
            "denied conflicting storage claim created a workload record",
        ));
    }

    let stopped = exchange(
        "workload-stop",
        "workload_stop",
        json!({
            "workload_id": WORKLOAD_ID,
            "expected_workload_revision": 1,
        }),
    )
    .map_err(|error| invalid_owned(format!("first workload stop failed: {error}")))?;
    if stopped["disposition"] != "desired_committed"
        || stopped["execution"] != "stopped"
        || stopped["capacity"] != "released"
    {
        return Err(invalid_owned(format!(
            "stop response did not record observed termination and release admission capacity: disposition={:?}, execution={:?}, capacity={:?}",
            stopped.get("disposition"),
            stopped.get("execution"),
            stopped.get("capacity"),
        )));
    }
    let stopped_observed = exchange(
        "workload-get-after-stop",
        "workload_get",
        json!({"workload_id": WORKLOAD_ID}),
    )
    .map_err(|error| invalid_owned(format!("stopped workload get failed: {error}")))?;
    if stopped_observed["desired"]["phase"] != "stopped"
        || stopped_observed["observed"]["phase"] != "stopped"
        || stopped_observed["observed"]["applied_revision"] != 2
    {
        return Err(invalid(
            "workload get did not confirm the exact stopped revision",
        ));
    }

    let reclaimed = exchange(
        "workload-submit-exclusive-after-stop",
        "workload_submit",
        submit_payload(&digest, CONFLICT_WORKLOAD_ID, 2),
    )
    .map_err(|error| invalid_owned(format!("workload reservation reclaim failed: {error}")))?;
    if reclaimed["admission"]["disposition"]["kind"] != "granted"
        || reclaimed["workload"]["disposition"] != "desired_committed"
        || reclaimed["admission"]["disposition"]["value"]["claims"]["storage_bytes"]["units"]
            != 4096
    {
        return Err(invalid_owned(format!(
            "exclusive storage reservation was not reclaimable after observed stop: {reclaimed}"
        )));
    }
    let reclaimed_workload_revision = reclaimed["workload"]["workload_revision"]
        .as_u64()
        .ok_or_else(|| invalid("reclaimed workload omitted its committed revision"))?;
    let reclaimed_stop = exchange(
        "workload-stop-reclaimed",
        "workload_stop",
        json!({
            "workload_id": CONFLICT_WORKLOAD_ID,
            "expected_workload_revision": reclaimed_workload_revision,
        }),
    )
    .map_err(|error| invalid_owned(format!("reclaimed workload stop failed: {error}")))?;
    if reclaimed_stop["execution"] != "stopped" || reclaimed_stop["capacity"] != "released" {
        return Err(invalid_owned(format!(
            "reclaimed workload did not stop and release its claim: execution={:?}, capacity={:?}",
            reclaimed_stop.get("execution"),
            reclaimed_stop.get("capacity"),
        )));
    }
    std::fs::write(MARKER, b"storage-exclusive-conflict-stop-reclaim-passed\n")?;
    Ok(())
}

fn health() -> io::Result<()> {
    let response = exchange("workload-health", "health", Value::Null)?;
    if response.get("status").and_then(Value::as_str) != Some("ok") {
        return Err(invalid("unexpected health response"));
    }
    Ok(())
}

fn submit_payload(digest: &str, workload_id: &str, expected_store_revision: u64) -> Value {
    json!({
        "workload_id": workload_id,
        "expected_store_revision": expected_store_revision,
        "backend": "native_process",
        "artifact_digest": digest,
    })
}

fn executable_digest() -> io::Result<String> {
    let bytes = std::fs::read("/proc/self/exe")?;
    Ok(Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn exchange(request_id: &str, operation: &str, payload: Value) -> io::Result<Value> {
    let request = json!({
        "protocol_version": 1,
        "request_id": request_id,
        "operation": operation,
        "payload": payload,
    });
    let bytes = serde_json::to_vec(&request).map_err(|_| invalid("cannot encode request"))?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME_BYTES {
        return Err(invalid("request exceeds broker frame limit"));
    }
    let mut stream = connect_with_retry()
        .map_err(|error| invalid_owned(format!("connect for {request_id} failed: {error}")))?;
    stream.set_read_timeout(Some(Duration::from_secs(8)))?;
    stream.set_write_timeout(Some(Duration::from_secs(8)))?;
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)?;
    stream.flush()?;

    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix).map_err(|error| {
        invalid_owned(format!(
            "read response prefix for {request_id} failed: {error}"
        ))
    })?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length == 0 || length > MAX_FRAME_BYTES {
        return Err(invalid("response exceeds broker frame limit"));
    }
    let mut response_bytes = vec![0; length];
    stream.read_exact(&mut response_bytes).map_err(|error| {
        invalid_owned(format!(
            "read response body for {request_id} failed: {error}"
        ))
    })?;
    let response: Value = serde_json::from_slice(&response_bytes)
        .map_err(|_| invalid("broker returned invalid JSON"))?;
    if response.get("protocol_version").and_then(Value::as_u64) != Some(1)
        || response.get("request_id").and_then(Value::as_str) != Some(request_id)
    {
        return Err(invalid("broker response binding mismatch"));
    }
    match response.get("result") {
        Some(Value::Object(result)) => match result.get("Ok") {
            Some(value) => Ok(value.clone()),
            None => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "broker rejected request: {}",
                    result.get("Err").unwrap_or(&Value::Null)
                ),
            )),
        },
        _ => Err(invalid("broker response has no result")),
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

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn invalid_owned(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn fail(message: &'static str) -> ! {
    eprintln!("ozma-admitted-workload-e2e: {message}");
    process::exit(1)
}
