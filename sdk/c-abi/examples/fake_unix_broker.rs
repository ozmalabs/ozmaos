//! Small protocol fixture for the Unix C-provider end-to-end smoke.
//! This fake broker deliberately does not implement production peer/session
//! authorization; it only validates transport framing and receipt replay IDs.

#[cfg(any(target_os = "linux", target_os = "macos"))]
use serde_json::{json, Value};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::io::{Read, Write};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::path::Path;

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn read_frame(stream: &mut UnixStream) -> Result<Value, Box<dyn std::error::Error>> {
    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix)?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length == 0 || length > 64 * 1024 {
        return Err("request frame out of bounds".into());
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body)?;
    Ok(serde_json::from_slice(&body)?)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn reply(
    stream: &mut UnixStream,
    request: &Value,
    result: Value,
) -> Result<(), Box<dyn std::error::Error>> {
    let body = serde_json::to_vec(&json!({
        "protocol_version": 1,
        "request_id": request["request_id"],
        "result": result,
    }))?;
    stream.write_all(&(body.len() as u32).to_be_bytes())?;
    stream.write_all(&body)?;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let socket = std::env::args_os().nth(1).ok_or("socket path required")?;
    let listener = UnixListener::bind(&socket)?;
    let mut retry_id = None;
    for index in 0..5 {
        let (mut stream, _) = listener.accept()?;
        let request = read_frame(&mut stream)?;
        if request["operation"] != "settings_get" {
            return Err("unexpected operation".into());
        }
        match index {
            0 => reply(&mut stream, &request, json!({"Ok":{"value":"dark"}}))?,
            1 => reply(&mut stream, &request, json!({"Err":"denied"}))?,
            2 => reply(&mut stream, &request, json!({"Err":"conflict"}))?,
            3 => {
                retry_id = Some(
                    request["request_id"]
                        .as_str()
                        .ok_or("missing request ID")?
                        .to_owned(),
                );
                // Simulate a lost response after the request reached the broker.
            }
            _ => {
                if Some(request["request_id"].as_str().ok_or("missing retry ID")?)
                    != retry_id.as_deref()
                {
                    return Err("retry did not reuse the prior request ID".into());
                }
                reply(&mut stream, &request, json!({"Ok":{"value":"replayed"}}))?;
            }
        }
    }
    std::fs::remove_file(Path::new(&socket))?;
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn main() {
    eprintln!("fake_unix_broker requires a Linux or macOS Unix-domain socket host");
}
