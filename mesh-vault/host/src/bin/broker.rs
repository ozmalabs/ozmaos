//! Disposable signed trials. Fixed synthetic data only.
mod admission;
mod journal;
mod restricted;
use journal::{Event, Journal, Mutation, OperationId};
use ozma_mesh_vault::{
    broker::*,
    channel::Channel,
    contract::{Error, Reference, Secret},
    native::Native,
};
use ozma_vault_host_trial::{bounded, recv, send};
use ozmad::app_session::{AppSessionContext, SessionAuthority, SessionRegistry};
use ozmad::broker::{
    BrokerRequest, Operation, PeerCredentials, RequestAuthorizer, StrictJson, PROTOCOL_VERSION,
};
use rand::{rngs::OsRng, RngCore};
use rustix::{
    net::sockopt::socket_peercred,
    process::{getgid, getuid},
};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::fd::AsRawFd,
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct Guard(Child);
impl Guard {
    fn reap(&mut self, deadline: Instant) -> io::Result<()> {
        while self.0.try_wait()?.is_none() {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        if !self.0.wait()?.success() {
            return Err(io::Error::other("client failed"));
        }
        Ok(())
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn digest(mut file: &File) -> io::Result<[u8; 32]> {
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
fn peer(stream: &UnixStream, child: &Child, expected: [u8; 32]) -> io::Result<PeerCredentials> {
    let p = socket_peercred(stream)?;
    if p.pid.as_raw_pid() as u32 != child.id()
        || p.uid != getuid()
        || p.gid != getgid()
        || digest(&File::open(format!("/proc/{}/exe", child.id()))?)? != expected
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(PeerCredentials {
        pid: child.id(),
        uid: p.uid.as_raw(),
        gid: p.gid.as_raw(),
    })
}
fn current(
    auth: &mut SessionAuthority,
    peer: PeerCredentials,
    expected: &AppSessionContext,
) -> bool {
    let probe = BrokerRequest {
        protocol_version: PROTOCOL_VERSION,
        request_id: "check".into(),
        operation: Operation::Health,
        payload: StrictJson(serde_json::json!({})),
    };
    auth.preflight(peer).is_ok() && auth.authorize(peer, &probe).as_ref() == Ok(expected)
}
fn random<const N: usize>() -> [u8; N] {
    let mut data = [0; N];
    OsRng.fill_bytes(&mut data);
    data
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args_os().len() != 1 {
        return Err("no arguments accepted".into());
    }
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let phase = std::env::var("OZMA_SYNTHETIC_RESTART").unwrap_or_default();
    let modes: &[&str] = match phase.as_str() {
        "" => &[
            "create",
            "unbound",
            "ungranted",
            "logout",
            "read",
            "workload",
            "ai",
        ],
        "seed" => &["create", "pending"],
        "resume" => &["ungranted", "fresh", "logout", "lock"],
        _ => return Err("invalid trial phase".into()),
    };
    let audit_dir = if phase.is_empty() {
        std::env::var_os("OZMA_TRIAL_JOURNAL_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| dir.path().to_owned())
    } else {
        let fixture = std::env::current_dir()?.join("synthetic-restart");
        if phase == "seed" {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(&fixture)?;
        } else {
            use std::os::unix::fs::MetadataExt;
            let dir_meta = fixture.symlink_metadata()?;
            let audit = fixture.join("trial.audit").symlink_metadata()?;
            if !dir_meta.is_dir()
                || dir_meta.uid() != getuid().as_raw()
                || dir_meta.mode() & 0o077 != 0
                || !audit.is_file()
                || audit.uid() != getuid().as_raw()
                || audit.mode() & 0o077 != 0
                || audit.nlink() != 1
            {
                return Err("expected private restart fixture".into());
            }
        }
        fixture
    };
    let mut stale = [0; 32];
    if phase == "resume" {
        io::stdin().read_exact(&mut stale)?;
        if !stale.iter().all(u8::is_ascii_hexdigit) {
            return Err("invalid alias".into());
        }
    }
    let mut journal = Journal::open(&audit_dir)?;
    let listener = UnixListener::bind(dir.path().join("broker.sock"))?;
    listener.set_nonblocking(true)?;
    let client = std::env::current_exe()?.with_file_name("client");
    let initial = digest(&File::open(&client)?)?;
    let mut app = admission::Trial::new(admission::APP, initial)?;
    let mut workload = admission::Trial::new(admission::WORKLOAD, initial)?;
    let mut ai = admission::Trial::new(admission::AI, initial)?;
    let provider = if phase.is_empty() {
        Native::create(
            &dir.path().join("store"),
            "mesh/team/demo",
            Secret::new(random::<32>().to_vec())?,
        )?
    } else {
        let store = audit_dir.join("store");
        let pass = Secret::new(b"public-synthetic-restart-only".to_vec())?;
        if phase == "seed" {
            Native::create(&store, "mesh/team/demo", pass)?
        } else {
            let native = Native::open(&store, "mesh/team/demo", pass)?;
            let retry = journal.mutate(OperationId(*b"trial-create-001"), Mutation::Create, || {
                panic!("duplicate dispatched")
            });
            assert_eq!(retry.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
            native
        }
    };
    let mut broker = Broker::new(provider, "mesh", "team", "demo")?;
    let mut authority = SessionAuthority::new(SessionRegistry::default());
    for (index, &mode) in modes.iter().enumerate() {
        let i = if phase == "resume" { index + 2 } else { index };
        // Resolve once per launch. A path replacement cannot redirect exec after verification.
        let executable = File::open(&client)?;
        let app_digest = digest(&executable)?;
        let admission = match mode {
            "workload" => &mut workload,
            "ai" => &mut ai,
            _ => &mut app,
        };
        let launch = admission.authorize(app_digest, random(), i)?;
        let context = launch.context;
        let mut child = Guard(
            Command::new(format!("/proc/self/fd/{}", executable.as_raw_fd()))
                .arg(mode)
                .current_dir(dir.path())
                .env_clear()
                .stdin(Stdio::null())
                .spawn()?,
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(e.into()),
            }
        };
        bounded(&stream)?;
        let credentials = peer(&stream, &child.0, app_digest)?;
        if mode != "unbound" {
            authority
                .bind_verified(credentials, context.clone(), launch.operations)
                .map_err(|_| "bind failed")?;
        }
        broker.revoke_all();
        if launch.app_id != admission::APP {
            restricted::run(
                &mut stream,
                &launch.app_id,
                deadline,
                &mut journal,
                |stream| {
                    Ok(current(
                        &mut authority,
                        peer(stream, &child.0, app_digest)?,
                        &context,
                    ))
                },
            )?;
        } else {
            let binding = Binding {
                mesh: "mesh".into(),
                tenant: "team".into(),
                principal: context.owner.clone(),
                device: "local".into(),
                session_generation: i as u64 + 1,
                app_digest,
                instance: random(),
                destination_id: [1; 16],
                item: Reference::parse("vault://demo/i")?,
                purpose: "demo-use".into(),
                audience: "fixture".into(),
                destination_generation: 1,
                action: if mode == "create" {
                    Action::Create
                } else {
                    Action::Deliver(1)
                },
            };
            // Session liveness alone never authorizes vault use. Separate trial policy.
            if !matches!(mode, "unbound" | "ungranted") {
                broker.install(vec![Grant {
                    binding: binding.clone(),
                    expires: deadline,
                }])?;
            }
            let mut channel = Channel::default();
            if !current(&mut authority, credentials, &context) {
                assert_eq!(mode, "unbound");
                journal.record(Event::ReadDenied)?;
                send(&mut stream, b"denied")?;
                // Drain the bounded synthetic client request before close.
                recv(&mut stream)?;
            } else {
                let frame = recv(&mut stream)?;
                let decision = channel.begin(&mut broker, &binding, true, &frame);
                if mode == "ungranted" {
                    assert!(decision.is_err());
                    journal.record(Event::ReadDenied)?;
                    send(&mut stream, b"denied")?;
                } else {
                    let alias = decision?;
                    send(&mut stream, alias.as_bytes())?;
                    if mode == "pending" {
                        assert_eq!(recv(&mut stream)?, b"received");
                        child.reap(deadline)?;
                        assert_eq!(broker.counters().dispatched, 1);
                        // End this process with the authorization still outstanding.
                        io::stdout().write_all(alias.as_bytes())?;
                        return Ok(());
                    }
                    if mode == "fresh" {
                        assert_ne!(alias.as_bytes(), stale);
                        send(&mut stream, &stale)?;
                        let old = recv(&mut stream)?;
                        assert!(current(
                            &mut authority,
                            peer(&stream, &child.0, app_digest)?,
                            &context
                        ));
                        assert!(matches!(
                            channel.finish(&mut broker, &binding, true, &old, None),
                            Err(Error::Denied)
                        ));
                        assert_eq!(broker.counters().dispatched, 0);
                        journal.record(Event::ReadDenied)?;
                        send(&mut stream, b"denied")?;
                    }
                    if mode == "lock" {
                        broker.lock();
                    }
                    if mode == "logout" {
                        authority
                            .revoke_session(&context.session)
                            .map_err(|_| "logout failed")?;
                        broker.revoke_all();
                    }
                    let consume = recv(&mut stream)?;
                    let live = current(
                        &mut authority,
                        peer(&stream, &child.0, app_digest)?,
                        &context,
                    );
                    if matches!(mode, "logout" | "lock") {
                        assert_eq!(live, mode == "lock");
                        assert!(matches!(
                            channel.finish(&mut broker, &binding, live, &consume, None),
                            Err(Error::Spent)
                        ));
                        journal.record(Event::ReadDenied)?;
                        send(&mut stream, b"denied")?;
                    } else {
                        assert!(live);
                        if mode == "create" {
                            let input = Secret::new(b"fixture-only".to_vec())?;
                            journal.mutate(
                                OperationId(*b"trial-create-001"),
                                Mutation::Create,
                                || match channel.finish(
                                    &mut broker,
                                    &binding,
                                    true,
                                    &consume,
                                    Some(input),
                                ) {
                                    Ok(Outcome::Written(1)) => Ok(()),
                                    _ => Err(io::Error::other("create result unknown")),
                                },
                            )?;
                        } else {
                            match channel.finish(&mut broker, &binding, true, &consume, None) {
                                Ok(Outcome::Delivered(value))
                                    if matches!(mode, "read" | "fresh")
                                        && value.expose() == b"fixture-only" =>
                                {
                                    journal.record(Event::ReadOk)?
                                }
                                _ => {
                                    journal.record(Event::ReadUnknown)?;
                                    return Err("unexpected outcome".into());
                                }
                            }
                        }
                        send(&mut stream, b"verified")?;
                        let replay = recv(&mut stream)?;
                        assert!(channel
                            .finish(&mut broker, &binding, true, &replay, None)
                            .is_err());
                        journal.record(if mode == "create" {
                            Event::MutationDenied(Mutation::Create)
                        } else {
                            Event::ReadDenied
                        })?;
                        send(&mut stream, b"denied")?;
                    }
                }
            }
            channel.close(&mut broker);
            broker.revoke_all();
        }
        authority
            .revoke_session(&context.session)
            .map_err(|_| "revoke failed")?;
        drop(stream);
        child.reap(deadline)?;
        if phase != "seed" {
            println!("PASS {mode}");
        }
    }
    assert_eq!(
        broker.counters().dispatched,
        if phase == "resume" { 1 } else { 2 }
    );
    broker.lock();
    drop(broker);
    drop(listener);
    drop(journal);
    dir.close()?;
    if phase.is_empty() {
        println!("PASS cleanup; 7 processes, 2 dispatches");
    }
    Ok(())
}
