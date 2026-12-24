use ozma_mesh_vault::{
    contract::Error,
    wire::{decode_error, decode_request, encode_error},
};
use serde_json::Value;

fn check(direction: &str, valid: bool, raw: &[u8]) {
    let result = match direction {
        "request" => decode_request(raw).map(|r| serde_json::to_value(r).unwrap()),
        "error" => decode_error(raw).map(|e| serde_json::from_slice(&encode_error(e)).unwrap()),
        _ => panic!("unknown fixture direction"),
    };
    assert_eq!(result.is_ok(), valid);
    if valid {
        assert_eq!(
            result.unwrap(),
            serde_json::from_slice::<Value>(raw).unwrap()
        );
    }
}

#[test]
fn requests_and_neutral_errors() {
    let examples: Vec<Value> = serde_json::from_str(include_str!("../wire/examples.json")).unwrap();
    assert_eq!(examples.len(), 13);
    for mut frame in examples {
        check("request", true, &serde_json::to_vec(&frame).unwrap());
        frame["principal"] = "untrusted".into();
        check("request", false, &serde_json::to_vec(&frame).unwrap());
    }
    let base = br#"{"version":1,"request_id":"r","op":"status"}"#;
    let mut bytes = base.to_vec();
    bytes.resize(16384, b' ');
    check("request", true, &bytes);
    bytes.push(b' ');
    check("request", false, &bytes);
    for input in [
        b"\xff".as_slice(),
        br#"{"version":1,"request_id":"r","op":"status","\u006fp":"status"}"#,
        br#"{"version":1,"request_id":"r","op":"status","secret":"x"}"#,
        br#"{"version":true,"request_id":"r","op":"status"}"#,
    ] {
        assert_eq!(decode_request(input).err(), Some(Error::InvalidRequest));
    }
    assert_eq!(
        decode_request(br#"{"version":2}"#).err(),
        Some(Error::Unsupported)
    );
    assert_eq!(decode_error(&encode_error(Error::Spent)), Ok(Error::Denied));
    check(
        "error",
        false,
        br#"{"version":1,"error":"denied","message":"x"}"#,
    );
}

#[test]
#[ignore = "requires Python 3 and jsonschema"]
fn python_schema_matches_rust() {
    let run = std::process::Command::new("python3")
        .args(["-B", "wire/conformance.py"])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let text = String::from_utf8(run.stdout).unwrap();
    assert!(text.lines().count() > 200);
    for line in text.lines() {
        let (direction, valid, raw): (String, bool, String) = serde_json::from_str(line).unwrap();
        check(&direction, valid, raw.as_bytes());
    }
}
