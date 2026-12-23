//! Development QEMU probe for the real forced-kernel QUIC StatusRead source.
//!
//! The RuntimeContext below is a synthetic host-authorized session fixture. It
//! exercises runtime handler/source composition, not host app authentication.

use ozmad::app_session::AppSessionContext;
use ozmad::broker::{BrokerRequest, Operation, RequestHandler, StrictJson, PROTOCOL_VERSION};
use ozmad::broker_runtime::{
    load_development_kernel_status_components, run_development_status_push, RuntimeContext,
};
use ozmad::forced_kernel_status_broker::ForcedKernelStatusBrokerService;
use serde_json::{json, Value};
use std::path::Path;

fn main() {
    if let Err(error) = run() {
        eprintln!("runtime_status_error={error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let policy_path = std::env::var_os("OZMA_2B_STATUS_POLICY")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| "/etc/ozma/kernel-quic-status.json".into());
    if !Path::new(&policy_path).is_file() {
        return Err("root-owned development policy is missing".into());
    }
    let (policy, source) =
        load_development_kernel_status_components(&policy_path, unsafe { libc::geteuid() })
            .map_err(|fault| format!("component load failed: {fault:?}"))?;
    let mut handler = ForcedKernelStatusBrokerService::with_source(policy, source, 30_000)
        .map_err(|fault| format!("handler construction failed: {fault:?}"))?;
    let context = RuntimeContext::App(Box::new(AppSessionContext {
        app_instance: "dashboard-development-instance".into(),
        session: "dashboard-development-session".into(),
        owner: "development-host-authority-fixture".into(),
        artifact_sha256: Some("a".repeat(64)),
        session_log_limits: None,
        settings: None,
    }));
    if std::env::var("OZMA_STATUS_PUSH").as_deref() == Ok("1") {
        let app = match &context {
            RuntimeContext::App(app) => app.as_ref(),
            _ => unreachable!(),
        };
        if std::env::var_os("OZMA_STATUS_LOCAL").is_some() {
            return local_dashboard(&policy_path, app);
        }
        let mut last = None;
        let mut count = 0;
        let revoke = std::env::var("OZMA_STATUS_REVOKE_AFTER_PUSH").as_deref() == Ok("1");
        let mut push = |previous| {
            run_development_status_push(
                &policy_path,
                unsafe { libc::geteuid() },
                app,
                previous,
                |snapshot| {
                    let cursor = (snapshot.generation, snapshot.sequence);
                    if last.is_some_and(|old| cursor <= old) {
                        return Err(ozmad::broker::BrokerFault::Unavailable);
                    }
                    last = Some(cursor);
                    count += 1;
                    println!("dashboard delivery {}:{}", cursor.0, cursor.1);
                    if revoke && count == 2 {
                        if policy_path != Path::new("/etc/ozma/kernel-quic-status.json") {
                            return Err(ozmad::broker::BrokerFault::Denied);
                        }
                        std::fs::rename("/fixture-status-revoked", &policy_path)
                            .map_err(|_| ozmad::broker::BrokerFault::Unavailable)?;
                    }
                    Ok(())
                },
            )
        };
        let mut result = push(None);
        let between = std::env::var("OZMA_STATUS_REVOKE_BETWEEN_SESSIONS").as_deref() == Ok("1");
        if std::env::var("OZMA_STATUS_RENEW").as_deref() == Ok("1") {
            let cursor = result.map_err(|e| format!("first stream failed: {e:?}"))?;
            if between {
                if policy_path != Path::new("/etc/ozma/kernel-quic-status.json") {
                    return Err("unexpected policy path".into());
                }
                std::fs::rename("/fixture-status-revoked", &policy_path)
                    .map_err(|e| e.to_string())?;
            }
            std::thread::sleep(std::time::Duration::from_millis(1100));
            result = push(Some(cursor));
        }
        if std::env::var("OZMA_STATUS_STALE").as_deref() == Ok("1") {
            if count != 3 || !matches!(result, Err(ozmad::broker::BrokerFault::Denied)) {
                return Err("stale stream accepted".into());
            }
            println!("stale renewal cursor denied");
            return Ok(());
        }
        if between {
            if count != 3 || !matches!(result, Err(ozmad::broker::BrokerFault::BackendUnavailable))
            {
                return Err("renewal was not denied after between-session revocation".into());
            }
            println!("renewal denied after revocation");
            return Ok(());
        }
        if revoke
            && count == 2
            && matches!(result, Err(ozmad::broker::BrokerFault::BackendUnavailable))
        {
            println!("push cancelled after revocation");
            return Ok(());
        }
        result.map_err(|fault| format!("StatusPush failed: {fault:?}"))?;
        let expected = if std::env::var("OZMA_STATUS_RENEW").as_deref() == Ok("1") {
            6
        } else {
            3
        };
        if count != expected {
            return Err(format!("push did not deliver exactly {expected} snapshots"));
        }
        println!("runtime-kernel-quic-status-push=passed");
        return Ok(());
    }
    let request = BrokerRequest {
        protocol_version: PROTOCOL_VERSION,
        request_id: "qemu-2b-runtime-status".into(),
        operation: Operation::StatusRead,
        payload: StrictJson(json!({ "profile": "org.ozma.indicators/1" })),
    };
    let subscription = std::env::var("OZMA_STATUS_SUBSCRIPTION").as_deref() == Ok("1");
    let mut last = None;
    let mut response = Value::Null;
    for index in 0..if subscription { 3 } else { 1 } {
        let mut next = request.clone();
        if subscription {
            next.request_id = format!("dashboard-read-{index}");
        }
        response = handler
            .handle(&context, &next)
            .map_err(|fault| format!("StatusRead failed: {fault:?}"))?;
        validate_response(&response)?;
        let cursor = (
            response["generation"].as_u64().unwrap(),
            response["sequence"].as_u64().unwrap(),
        );
        if last.is_some_and(|previous| cursor <= previous) {
            return Err("stale status cursor".into());
        }
        last = Some(cursor);
        if subscription {
            println!("dashboard delivery {}:{}", cursor.0, cursor.1);
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }
    if subscription {
        // Replace only the explicitly selected disposable guest policy.
        if policy_path != std::path::Path::new("/etc/ozma/kernel-quic-status.json")
            || !Path::new("/fixture-status-revoked").is_file()
        {
            return Err("missing guest revocation fixture".into());
        }
        std::fs::rename("/fixture-status-revoked", &policy_path).map_err(|e| e.to_string())?;
        let before = handler.effects().status_payloads_delivered;
        if before != 3
            || handler.handle(&context, &request).is_ok()
            || handler.effects().status_payloads_delivered != before
        {
            return Err("revoked subscription delivered status".into());
        }
        println!("subscription cancelled after revocation");
    }
    println!("runtime-forced-kernel-handler=development-only");
    println!("runtime-kernel-quic-status-read=passed");
    println!("runtime-kernel-quic-status-response={}", response);
    println!("runtime-kernel-quic-status-effects={:?}", handler.effects());
    println!("runtime-context=synthetic-host-authorized-fixture");
    println!("guest-result=passed qualification=none");
    Ok(())
}

fn local_dashboard(path: &Path, app: &AppSessionContext) -> Result<(), String> {
    use ozmad::{
        app_session::{SessionAuthority, SessionRegistry},
        broker::{BrokerFault, PeerCredentials},
        mapping_bootstrap::{ChannelContext, ProfileKey},
        mapping_bootstrap_broker::MappingReadyRegistry,
    };
    use std::{
        io::{BufRead, BufReader},
        os::unix::net::UnixStream,
        sync::atomic::AtomicBool,
        time::Duration,
    };
    let peer = PeerCredentials {
        pid: std::process::id(),
        uid: unsafe { libc::getuid() },
        gid: unsafe { libc::getgid() },
    };
    let sessions = SessionAuthority::new(SessionRegistry::default());
    let ready = MappingReadyRegistry::default();
    let deny = || -> Result<(), String> {
        let (sock, _client) = UnixStream::pair().map_err(|e| e.to_string())?;
        if ozmad::dashboard_subscription::serve(
            sock,
            path,
            sessions.clone(),
            ready.clone(),
            &AtomicBool::new(false),
        ) != Err(BrokerFault::Denied)
        {
            return Err("unexpected dashboard admission".into());
        }
        Ok(())
    };
    deny()?;
    sessions
        .bind_verified(
            peer,
            app.clone(),
            vec![Operation::StatusRead, Operation::MappingBootstrap],
        )
        .map_err(|e| format!("bind: {e:?}"))?;
    deny()?;
    let key = ChannelContext {
        fresh: true,
        authenticated: true,
        ordered: true,
        reliable: true,
        bidirectional: true,
        attachment: app.session.clone(),
        service_instance: "status-peer-development".into(),
        caller_scope: app.app_instance.clone(),
    }
    .binding_key()
    .map_err(|_| "binding")?;
    ready
        .activate(
            key,
            ProfileKey::from_descriptor_octets(include_bytes!(
                "../../../../sdk/c-abi/contracts/status-mapping-descriptor-v1.json"
            )),
        )
        .map_err(|_| "ready")?;
    let (sock, client) = UnixStream::pair().map_err(|e| e.to_string())?;
    client
        .set_read_timeout(Some(Duration::from_secs(15)))
        .map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(client);
    let authority = sessions.clone();
    let policy = path.to_owned();
    let worker = std::thread::spawn(move || {
        ozmad::dashboard_subscription::serve(
            sock,
            &policy,
            authority,
            ready,
            &AtomicBool::new(false),
        )
    });
    for sequence in 19..=24 {
        let mut line = String::new();
        reader.read_line(&mut line).map_err(|e| e.to_string())?;
        let frame: Value = serde_json::from_str(&line).map_err(|e| e.to_string())?;
        if frame["generation"] != 7
            || frame["sequence"] != sequence
            || frame["flags_v1"] != json!([1])
        {
            return Err("wrong dashboard frame".into());
        }
    }
    sessions.revoke_pid(peer.pid).map_err(|_| "revoke")?;
    if worker.join().map_err(|_| "worker panic")? != Err(BrokerFault::Denied)
        || !reader.fill_buf().map_err(|e| e.to_string())?.is_empty()
    {
        return Err("session withdrawal did not close dashboard".into());
    }
    println!("local dashboard admission renewal and withdrawal passed");
    Ok(())
}

fn validate_response(response: &Value) -> Result<(), String> {
    if response.get("profile").and_then(Value::as_str) != Some("org.ozma.indicators/1")
        || response
            .get("generation")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            == 0
        || response
            .get("sequence")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            == 0
        || response
            .get("flags")
            .and_then(|flags| flags.get("online"))
            .and_then(Value::as_bool)
            != Some(true)
    {
        return Err("StatusRead response did not match the bounded fixture".into());
    }
    Ok(())
}
