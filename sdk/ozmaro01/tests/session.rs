use ozmad::{
    app_session::{AppSessionContext, SessionAuthority, SessionRegistry},
    broker::{BrokerRequest, Operation, StrictJson, PROTOCOL_VERSION},
};
use ozmaro01_readonly_provider::{Apertures, FileDevice, Provider};
use std::{
    io::{Read, Write},
    os::{fd::AsRawFd, unix::net::UnixStream},
    process::Command,
};
#[test]
fn session_bound_range() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../ozma-sdk/python");
    let path = std::env::temp_dir().join(format!("ozro-session-{}.img", std::process::id()));
    let result=Command::new("python3").env("PYTHONPATH",dir).arg("-c").arg(r#"
import sys
from ozma_sdk.delivery import bundle
info=bundle(sys.argv[1],[dict(id='demo',kind='files',title='Demo',files=[dict(path='blob',size=20000)])],[('demo','blob',b'ab'*10000)])
sys.stdout.buffer.write(bytes.fromhex(info['pin']))
"#).arg(&path).output().unwrap();
    assert!(
        result.status.success(),
        "{:?}",
        String::from_utf8_lossy(&result.stderr)
    );
    let d = FileDevice(std::fs::File::open(&path).unwrap());
    std::fs::remove_file(path).unwrap();
    let provider = Provider::open(&d, result.stdout.try_into().unwrap(), &mut [0; 4096]).unwrap();
    let ctx = AppSessionContext {
        app_instance: "demo@instance".into(),
        owner: "user:42".into(),
        session: "demo-session".into(),
        artifact_sha256: None,
        session_log_limits: None,
        settings: None,
    };
    let mut api = Apertures {
        provider: &provider,
        grants: [(
            (
                ctx.owner.clone(),
                ctx.session.clone(),
                ctx.app_instance.clone(),
                "blob".into(),
            ),
            ("file:demo:blob".into(), provider.head()),
        )]
        .into(),
    };
    let (mut server, mut client) = UnixStream::pair().unwrap();
    let peer = ozmaos_unix_peer_credentials::peer_credentials(server.as_raw_fd()).unwrap();
    let mut auth = SessionAuthority::new(SessionRegistry::default());
    auth.bind_verified(peer, ctx, vec![Operation::OzmaFsRead])
        .unwrap();
    for key in ["blob", "secret"] {
        let req = BrokerRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: "read-1".into(),
            operation: Operation::OzmaFsRead,
            payload: StrictJson(serde_json::json!({"key":key,"offset":16383,"length":3})),
        };
        let raw = serde_json::to_vec(&req).unwrap();
        client.write_all(&(raw.len() as u32).to_be_bytes()).unwrap();
        client.write_all(&raw).unwrap();
        api.serve_one(&mut server, &mut auth).unwrap();
        let mut prefix = [0; 4];
        client.read_exact(&mut prefix).unwrap();
        let mut body = vec![0; u32::from_be_bytes(prefix) as usize];
        client.read_exact(&mut body).unwrap();
        let data: serde_json::Value = serde_json::from_slice(&body).unwrap();
        if key == "blob" {
            assert_eq!(
                data["result"]["Ok"]["bytes"],
                serde_json::json!([98, 97, 98]),
                "{data}"
            )
        } else {
            assert_eq!(data["result"]["Err"], "denied")
        }
    }
    auth.revoke_session("demo-session").unwrap();
    assert!(api.serve_one(&mut server, &mut auth).is_err());
}
