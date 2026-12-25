//! Fixture client. Receives a receipt only. No password input or output.
use ozma_vault_host_trial::{bounded, recv, send, AI_CHECK, STATUS, WORKLOAD_CHECK};
use serde_json::json;
use std::os::unix::net::UnixStream;

fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let (Some(mode), None) = (args.next(), args.next()) else {
        return Err(std::io::ErrorKind::InvalidInput.into());
    };
    let mut stream = UnixStream::connect("broker.sock")?;
    bounded(&stream)?;
    let request = match mode.as_str() {
        "workload" | "ai" => {
            let (allowed, other) = if mode == "workload" {
                (WORKLOAD_CHECK, AI_CHECK)
            } else {
                (AI_CHECK, WORKLOAD_CHECK)
            };
            let denied = b"denied".as_slice();
            for (frame, expected) in [
                (b"v1 read *".as_slice(), denied),
                (other, denied),
                (allowed, STATUS),
                (allowed, denied), // replay
                (allowed, denied), // revoked before use
            ] {
                send(&mut stream, frame)?;
                assert_eq!(recv(&mut stream)?, expected);
            }
            return Ok(());
        }
        "create" => {
            json!({"version":1,"op":"create","reference":"vault://demo/i","request_id":"save","kind":"password"})
        }
        "read" | "logout" | "lock" | "pending" | "fresh" | "ungranted" | "unbound" => {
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
    if mode == "pending" {
        return send(&mut stream, b"received");
    }
    let consume = |alias: &[u8]| {
        json!({"version":1,"op":"consume","request_id":"consume","handle_id":std::str::from_utf8(alias).unwrap()}).to_string()
    };
    if mode == "fresh" {
        let stale = recv(&mut stream)?;
        assert_ne!(stale, response);
        send(&mut stream, consume(&stale).as_bytes())?;
        assert!(recv(&mut stream)? == b"denied");
    }
    let use_frame = consume(&response);
    send(&mut stream, use_frame.as_bytes())?;
    let result = recv(&mut stream)?;
    if matches!(mode.as_str(), "logout" | "lock") {
        assert!(result == b"denied");
        return Ok(());
    }
    assert!(result == b"verified");
    send(&mut stream, use_frame.as_bytes())?;
    assert!(recv(&mut stream)? == b"denied");
    Ok(())
}
