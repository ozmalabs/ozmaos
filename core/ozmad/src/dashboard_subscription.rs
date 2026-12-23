//! Opt-in, serial dashboard delivery for the development kernel transport.
use crate::app_session::{AppSessionContext, SessionAuthority};
use crate::broker::{
    self, BrokerFault, BrokerRequest, Operation, RequestAuthorizer, StrictJson, PROTOCOL_VERSION,
};
use crate::forced_kernel_status_broker::ForcedKernelStatusPolicy;
use crate::kernel_quic_status_source::{
    DevelopmentKernelQuicStatusSource as Source, DevelopmentKernelStatusPolicy as Policy,
};
use crate::mapping_bootstrap_broker::MappingReadyRegistry;
use serde_json::json;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const PROFILE: &str = "org.ozma.indicators/1";

fn authorize(
    stream: &UnixStream,
    sessions: &mut SessionAuthority,
    shutdown: &AtomicBool,
) -> Result<AppSessionContext, BrokerFault> {
    let mut p = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLIN | libc::POLLRDHUP,
        revents: 0,
    };
    // No client data is part of the protocol. Reject input and hangups.
    if shutdown.load(Ordering::Acquire) || unsafe { libc::poll(&mut p, 1, 0) } != 0 {
        return Err(BrokerFault::Denied);
    }
    let peer = broker::peer_credentials(stream.as_raw_fd()).map_err(|_| BrokerFault::Denied)?;
    let mut request = BrokerRequest {
        protocol_version: PROTOCOL_VERSION,
        request_id: "dashboard".into(),
        operation: Operation::StatusRead,
        payload: StrictJson(json!({"profile":PROFILE})),
    };
    let app = sessions.authorize(peer, &request)?;
    request.operation = Operation::MappingBootstrap;
    if !app
        .artifact_sha256
        .as_ref()
        .is_some_and(|digest| digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()))
        || sessions.authorize(peer, &request)? != app
    {
        return Err(BrokerFault::Denied);
    }
    Ok(app)
}

/// One connected consumer; the server owns the cursor across QUIC renewals.
pub fn serve(
    mut stream: UnixStream,
    path: &Path,
    mut sessions: SessionAuthority,
    ready: MappingReadyRegistry,
    shutdown: &AtomicBool,
) -> Result<(), BrokerFault> {
    stream
        .set_nonblocking(true)
        .map_err(|_| BrokerFault::Unavailable)?;
    let app = authorize(&stream, &mut sessions, shutdown)?;
    let mut source = Source::load_root_owned(path, 0)?;
    let policy = Policy::from_source(&source).with_mapping_ready_registry(ready.clone());
    source = source.with_mapping_ready_registry(ready);
    let mut cursor = None;
    loop {
        if authorize(&stream, &mut sessions, shutdown)? != app {
            return Err(BrokerFault::Denied);
        }
        let binding = policy.binding_for(&app, PROFILE)?;
        let next = source.dashboard_push(&app, &binding, cursor, |snapshot| {
            let frame = json!({
                "profile": snapshot.profile,
                "generation": snapshot.generation,
                "sequence": snapshot.sequence,
                "captured_at_ms": snapshot.captured_at_ms,
                "flags_v1": snapshot.flags_v1,
            });
            let mut line = serde_json::to_vec(&frame).map_err(|_| BrokerFault::Unavailable)?;
            line.push(b'\n');
            if authorize(&stream, &mut sessions, shutdown)? != app {
                return Err(BrokerFault::Denied);
            }
            stream
                .write_all(&line)
                .map_err(|_| BrokerFault::Unavailable)
        })?;
        cursor = Some(next);
        // Bound reconnect rate independently of the peer's frame rate.
        for _ in 0..11 {
            std::thread::sleep(Duration::from_millis(100));
            if authorize(&stream, &mut sessions, shutdown)? != app {
                return Err(BrokerFault::Denied);
            }
        }
    }
}

pub fn listen(
    path: PathBuf,
    sessions: SessionAuthority,
    ready: MappingReadyRegistry,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    let listener =
        crate::broker_listener::BrokerListener::bind_fresh(Path::new("/run/ozma/dashboard.sock"))?;
    while !shutdown.load(Ordering::Acquire) {
        match listener.accept_local() {
            Ok(stream) => {
                let _ = serve(stream, &path, sessions.clone(), ready.clone(), shutdown);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                ) =>
            {
                continue
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50))
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_session::SessionRegistry;
    #[test]
    fn subscription_checks_both_operations_identity_shutdown_and_input() {
        let (stream, mut client) = UnixStream::pair().unwrap();
        let peer = broker::peer_credentials(stream.as_raw_fd()).unwrap();
        let mut sessions = SessionAuthority::new(SessionRegistry::default());
        let stop = AtomicBool::new(false);
        let mut app = AppSessionContext {
            owner: "owner".into(),
            session: "session".into(),
            app_instance: "app".into(),
            artifact_sha256: None,
            settings: None,
            session_log_limits: None,
        };
        let both = vec![Operation::StatusRead, Operation::MappingBootstrap];
        sessions
            .bind_verified(peer, app.clone(), both.clone())
            .unwrap();
        assert_eq!(
            authorize(&stream, &mut sessions, &stop),
            Err(BrokerFault::Denied)
        );
        app.artifact_sha256 = Some("c".repeat(64));
        for op in both.clone() {
            sessions.bind_verified(peer, app.clone(), vec![op]).unwrap();
            assert_eq!(
                authorize(&stream, &mut sessions, &stop),
                Err(BrokerFault::Denied)
            );
        }
        sessions.bind_verified(peer, app.clone(), both).unwrap();
        assert_eq!(authorize(&stream, &mut sessions, &stop), Ok(app));
        assert_eq!(
            authorize(&stream, &mut sessions, &AtomicBool::new(true)),
            Err(BrokerFault::Denied)
        );
        client.write_all(b"x").unwrap();
        assert_eq!(
            authorize(&stream, &mut sessions, &stop),
            Err(BrokerFault::Denied)
        );
    }
}
