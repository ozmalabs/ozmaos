//! Disposable service embedding: trust only the harness and its browser child.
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
    fs::{self, File},
    io::{self, Read},
};

fn digest(path: &str) -> io::Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut buf = [0; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    Ok(hash.finalize().into())
}
fn parent(pid: u32) -> Option<u32> {
    fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("PPid:")?.trim().parse().ok())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args_os().len() != 1
        || std::env::var("OZMA_SYNTHETIC_STORE")?.as_str() != "fixture"
    {
        return Err("fixture only".into());
    }
    let supervisor = parent(std::process::id()).ok_or("missing harness")?;
    let cli = digest("/tmp/service/mesh-vault-ctl")?;
    let browser = digest("/tmp/browser")?;
    if cli == browser {
        return Err("ambiguous profile".into());
    }
    let mut command = admission::Trial::new(admission::APP, cli)?;
    let mut web = admission::Trial::new("org.ozma.browser-trial", browser)?;
    let mut sessions = SessionAuthority::new(SessionRegistry::default());
    let mut serial = 0usize;
    mesh_vault_service::serve_with_admission(move |pid, measured, _operation| {
        // The service independently checked each exact executable + command.
        // Restrict admission further to this process family in the private test.
        let Some(owner) = parent(pid) else {
            return false;
        };
        let profile = if measured == cli && owner == supervisor {
            &mut command
        } else if measured == browser
            && parent(owner) == Some(supervisor)
            && fs::read_link(format!("/proc/{owner}/exe"))
                .is_ok_and(|p| p == std::path::Path::new("/tmp/browser"))
        {
            &mut web
        } else {
            return false;
        };
        if serial >= 64 {
            return false;
        }
        serial += 1;
        let Ok(launch) = profile.authorize(measured, rand::random(), serial) else {
            return false;
        };
        let peer = PeerCredentials {
            pid,
            uid: getuid().as_raw(),
            gid: getgid().as_raw(),
        };
        let expected = launch.context;
        if sessions
            .bind_verified(peer, expected.clone(), launch.operations)
            .is_err()
        {
            return false;
        }
        let probe = BrokerRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: "service-trial".into(),
            operation: Operation::Health,
            payload: StrictJson(serde_json::json!({})),
        };
        let allowed = sessions.preflight(peer).is_ok()
            && sessions.authorize(peer, &probe).as_ref() == Ok(&expected)
            && parent(pid) == Some(owner);
        sessions.revoke_pid(pid).is_ok() && allowed
    })?;
    Ok(())
}
