//! Fixture client. Receives a receipt only. No password input or output.
use ozma_vault_host_trial::{bounded, recv, send};
use serde_json::json;
use std::os::unix::net::UnixStream;

fn main() -> std::io::Result<()> {
    let mode = std::env::args().nth(1).unwrap();
    let mut stream = UnixStream::connect("broker.sock")?;
    bounded(&stream)?;
    let request = match mode.as_str() {
        "create" => {
            json!({"version":1,"op":"create","reference":"vault://demo/i","request_id":"save","kind":"password"})
        }
        "read" | "logout" | "ungranted" | "unbound" => {
            json!({"version":1,"op":"authorize","request_id":"use","reference":"vault://demo/i","revision":1,"action":"deliver_once","purpose":"demo-use","audience":"fixture","destination_id":"01".repeat(16),"destination_generation":1,"ttl_seconds":10})
        }
        _ => return Err(std::io::ErrorKind::InvalidInput.into()),
    };
    send(&mut stream, request.to_string().as_bytes())?;
    let response = recv(&mut stream)?;
    if matches!(mode.as_str(), "ungranted" | "unbound") {
        assert!(response == b"denied");
        return Ok(());
    }
    assert_eq!(response.len(), 32);
    let use_frame=json!({"version":1,"op":"consume","request_id":"consume","handle_id":std::str::from_utf8(&response).unwrap()}).to_string();
    send(&mut stream, use_frame.as_bytes())?;
    let result = recv(&mut stream)?;
    if mode == "logout" {
        assert!(result == b"denied");
        return Ok(());
    }
    assert!(result == b"verified");
    send(&mut stream, use_frame.as_bytes())?;
    assert!(recv(&mut stream)? == b"denied");
    Ok(())
}
