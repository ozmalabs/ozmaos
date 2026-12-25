//! The parent launches a signed CLI, holds it until binding and rechecks the
//! actual peer through ozmad on the service thread. Fixed synthetic commands.
#[path = "../src/bin/admission/mod.rs"]
mod admission;
use ozmad::{
    app_session::{SessionAuthority, SessionRegistry},
    broker::{
        BrokerRequest, Operation, PeerCredentials, RequestAuthorizer, StrictJson, PROTOCOL_VERSION,
    },
};
use rustix::process::{getgid, getuid};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

#[test]
fn signed_session_is_required_at_service_dispatch() {
    // Re-exec an isolated test process so environment and umask never leak
    // into another test. The helper process is the unprivileged client.
    let dir = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let exe = std::env::current_exe().unwrap();
    let digest = Sha256::digest(fs::read(env!("CARGO_BIN_EXE_admitted-client")).unwrap());
    let mut server = Command::new(exe)
        .args(["--ignored", "--exact", "run_server", "--nocapture"])
        .env_clear()
        .env("XDG_RUNTIME_DIR", dir.path())
        .env("OZMA_SYNTHETIC_STORE", "fixture")
        .env(
            "OZMA_SYNTHETIC_ALLOWLIST",
            format!("cli:{digest:x}:savealpha,verifyalpha,shutdown"),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    server
        .stdin
        .take()
        .unwrap()
        .write_all(&rand::random::<[u8; 32]>())
        .unwrap();
    let output = server.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("verified admission boundaries"));
}

#[test]
#[ignore = "launched with a private socket and test environment"]
fn run_server() {
    let exe = env!("CARGO_BIN_EXE_admitted-client");
    let digest: [u8; 32] = Sha256::digest(fs::read(exe).unwrap()).into();
    let mut trust = admission::Trial::new(admission::APP, digest).unwrap();
    let authority = SessionAuthority::new(SessionRegistry::default());
    let mut live = authority.clone();
    let grant = Arc::new(Mutex::new(
        None::<(u32, ozmad::app_session::AppSessionContext, String)>,
    ));
    let current = grant.clone();
    let server = thread::spawn(move || {
        mesh_vault_service::serve_with_admission(move |pid, hash, cmd| {
            let Some((expected, context, op)) = current.lock().unwrap().take() else {
                return false;
            };
            if hash != digest || pid != expected || op != cmd {
                return false;
            }
            let peer = credentials(pid);
            let request = BrokerRequest {
                protocol_version: PROTOCOL_VERSION,
                request_id: "fixture".into(),
                operation: Operation::Health,
                payload: StrictJson(serde_json::json!({})),
            };
            live.preflight(peer).is_ok() && live.authorize(peer, &request).as_ref() == Ok(&context)
        })
    });
    let socket = std::path::PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap())
        .join("mesh-vault-synthetic/broker.sock");
    let limit = Instant::now() + Duration::from_secs(25);
    while !socket.exists() {
        assert!(!server.is_finished() && Instant::now() < limit);
        thread::sleep(Duration::from_millis(10));
    }
    for (i, (op, expected)) in [
        ("savealpha", "denied"),
        ("savealpha", "denied"),
        ("savealpha", "saved"),
        ("verifyalpha", "denied"),
        ("verifyalpha", "verified"),
        ("shutdown", "stopping"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut child = Command::new(exe)
            .env("TRIAL_OP", op)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let peer = credentials(child.id());
        if i != 0 {
            let launch = trust.authorize(digest, rand::random(), i).unwrap();
            authority
                .bind_verified(peer, launch.context.clone(), launch.operations)
                .unwrap();
            let allowed = if i == 1 { "verifyalpha" } else { op };
            if i == 3 {
                authority.revoke_session(&launch.context.session).unwrap();
            }
            *grant.lock().unwrap() = Some((peer.pid, launch.context, allowed.into()));
        }
        child.stdin.take().unwrap().write_all(b"!").unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == expected
        );
        assert!(grant.lock().unwrap().is_none());
        authority.revoke_pid(peer.pid).unwrap();
    }
    server.join().unwrap().unwrap();
    println!("verified admission boundaries");
}
fn credentials(pid: u32) -> PeerCredentials {
    PeerCredentials {
        pid,
        uid: getuid().as_raw(),
        gid: getgid().as_raw(),
    }
}
