//! Private, single-use test socket. Only control messages cross the socket.
#![cfg(target_os = "linux")]
use ozma_mesh_vault::{broker::*, channel::Channel, contract::*, native::Native};
use rustix::{
    net::sockopt::socket_peercred,
    process::{getgid, getpid, getuid},
};
use serde_json::json;
use std::{
    io::{Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    time::{Duration, Instant},
};

fn exchange(client: &mut UnixStream, server: &mut UnixStream, frame: serde_json::Value) -> Vec<u8> {
    let buf = serde_json::to_vec(&frame).unwrap();
    client.write_all(&(buf.len() as u32).to_be_bytes()).unwrap();
    client.write_all(&buf).unwrap();
    let mut len = [0; 4];
    server.read_exact(&mut len).unwrap();
    let size = u32::from_be_bytes(len) as usize;
    assert!(size <= MAX_CONTROL);
    let mut buf = vec![0; size];
    server.read_exact(&mut buf).unwrap();
    buf
}

#[test]
fn control_only_two_local_connections() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dir.path().join("test.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let provider = Native::create(
        &dir.path().join("demo.db"),
        "m/t/p",
        Secret::new(vec![5; 32]).unwrap(),
    )
    .unwrap();
    let mut broker = Broker::new(provider, "m", "t", "p").unwrap();
    let mut scope = Binding {
        mesh: "m".into(),
        tenant: "t".into(),
        principal: "u".into(),
        device: "d".into(),
        session_generation: 1,
        app_digest: [1; 32],
        instance: [2; 16],
        destination_id: [3; 16],
        item: Reference::parse("vault://p/i").unwrap(),
        purpose: "login".into(),
        audience: "endpoint".into(),
        destination_generation: 1,
        action: Action::Create,
    };
    let mut channel = Channel::default();
    for op in ["create", "authorize"] {
        let mut client = UnixStream::connect(&socket).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let cred = socket_peercred(&server).unwrap();
        assert_eq!(
            (cred.pid, cred.uid, cred.gid),
            (getpid(), getuid(), getgid())
        );
        let input = if op == "create" {
            Some(Secret::new(vec![7; 32]).unwrap())
        } else {
            scope.instance = [4; 16];
            scope.app_digest = [7; 32];
            scope.action = Action::Deliver(1);
            None
        };
        broker
            .install(vec![Grant {
                binding: scope.clone(),
                expires: Instant::now() + Duration::from_secs(60),
            }])
            .unwrap();
        let frame = if op == "create" {
            json!({"version":1,"op":op,"kind":"password","request_id":"one","reference":"vault://p/i"})
        } else {
            json!({"version":1,"op":op,"revision":1,"purpose":"login","audience":"endpoint","reference":"vault://p/i","request_id":"two","action":"deliver_once","destination_id":"03".repeat(16),"destination_generation":1,"ttl_seconds":5})
        };
        let request = exchange(&mut client, &mut server, frame);
        assert!(channel.begin(&mut broker, &scope, false, &request).is_err());
        let first = channel.begin(&mut broker, &scope, true, &request).unwrap();
        let release = exchange(
            &mut client,
            &mut server,
            json!({"version":1,"op":"release","request_id":"cancel","handle_id":first}),
        );
        assert_eq!(
            Channel::default().release(&mut broker, &release),
            Err(Error::Denied)
        );
        channel.release(&mut broker, &release).unwrap();
        assert_eq!(channel.release(&mut broker, &release), Err(Error::Denied));
        let id = channel.begin(&mut broker, &scope, true, &request).unwrap();
        assert_eq!(channel.release(&mut broker, &release), Err(Error::Denied));
        server.write_all(id.as_bytes()).unwrap();
        let mut token = [0; 32];
        client.read_exact(&mut token).unwrap();
        let consume = exchange(
            &mut client,
            &mut server,
            json!({"version":1,"op":"consume","request_id":"finish","handle_id":std::str::from_utf8(&token).unwrap()}),
        );
        assert!(Channel::default()
            .finish(&mut broker, &scope, true, &consume, None)
            .is_err());
        match channel
            .finish(&mut broker, &scope, true, &consume, input)
            .unwrap()
        {
            Outcome::Written(1) if op == "create" => {}
            Outcome::Delivered(s) if op == "authorize" => assert!(s.expose() == [7; 32]),
            _ => panic!(),
        }
        assert!(channel
            .finish(&mut broker, &scope, true, &consume, None)
            .is_err());
        channel.close(&mut broker);
    }
    broker.lock();
    assert_eq!(broker.counters().dispatched, 2);
}
