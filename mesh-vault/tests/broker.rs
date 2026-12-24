use ozma_mesh_vault::{broker::*, contract::*, memory::Memory, native::Native};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

fn scope(action: Action) -> Binding {
    Binding {
        mesh: "demo".into(),
        tenant: "org".into(),
        principal: "user-a".into(),
        device: "device-a".into(),
        session_generation: 1,
        app_digest: [1; 32],
        instance: [1; 16],
        destination_id: [3; 16],
        item: Reference::parse("vault://personal/item.01").unwrap(),
        purpose: "desktop-login".into(),
        audience: "target.01".into(),
        destination_generation: 1,
        action,
    }
}
fn grant(b: &Binding) -> Grant {
    Grant {
        binding: b.clone(),
        expires: Instant::now() + Duration::from_secs(90),
    }
}
fn memory() -> Memory {
    Memory::new("demo", "org", "personal").unwrap()
}
fn value(n: u8) -> Secret {
    Secret::new(vec![n; 48]).unwrap()
}
fn exercise<P: Provider>(provider: P) {
    let mut b = Broker::new(provider, "demo", "org", "personal").unwrap();
    let create = scope(Action::Create);
    let mut read = scope(Action::Deliver(1));
    read.app_digest = [2; 32];
    read.instance = [2; 16];
    read.purpose = "cli-use".into();
    let replace = scope(Action::Replace(1));
    let delete = scope(Action::Delete(2));
    assert!(matches!(b.authorize(&create, true), Err(Error::Denied)));
    b.install(vec![
        grant(&create),
        grant(&read),
        grant(&replace),
        grant(&delete),
    ])
    .unwrap();
    let h = b.authorize(&create, true).unwrap();
    assert!(matches!(
        b.consume(&h, &create, true, Some(value(4))),
        Ok(Outcome::Written(1))
    ));
    let h = b.authorize(&read, true).unwrap();
    match b.consume(&h, &read, true, None).unwrap() {
        Outcome::Delivered(v) => assert!(v.expose() == [4; 48]),
        _ => panic!(),
    }
    let stale = b.authorize(&read, true).unwrap();
    let h = b.authorize(&replace, true).unwrap();
    assert!(matches!(
        b.consume(&h, &replace, true, Some(value(6))),
        Ok(Outcome::Written(2))
    ));
    assert!(matches!(
        b.consume(&stale, &read, true, None),
        Err(Error::Unavailable)
    ));
    let h = b.authorize(&delete, true).unwrap();
    assert!(matches!(
        b.consume(&h, &delete, true, None),
        Ok(Outcome::Deleted)
    ));
    assert!(b.authorize(&read, true).is_err());
    let h = b.authorize(&create, true).unwrap();
    assert!(b.consume(&h, &create, true, Some(value(8))).is_err());
    b.lock();
    assert!(b.authorize(&read, true).is_err());
}

#[test]
fn two_clients_two_providers() {
    exercise(memory());
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    exercise(Native::create(&dir.path().join("demo.db"), "demo/org/personal", value(9)).unwrap());
}

#[test]
fn single_dispatch_under_contention() {
    let mut b = Broker::new(memory(), "demo", "org", "personal").unwrap();
    let c = scope(Action::Create);
    b.install(vec![grant(&c)]).unwrap();
    let handle = Arc::new(b.authorize(&c, true).unwrap());
    let broker = Arc::new(Mutex::new(b));
    let workers: Vec<_> = (0..16)
        .map(|_| {
            let (b, h, c) = (broker.clone(), handle.clone(), c.clone());
            std::thread::spawn(move || {
                match b.lock().unwrap().consume(&h, &c, true, Some(value(1))) {
                    Ok(Outcome::Written(1)) => 1,
                    Err(Error::Spent) => 0,
                    _ => panic!(),
                }
            })
        })
        .collect();
    assert_eq!(
        workers
            .into_iter()
            .map(|w| w.join().unwrap())
            .sum::<usize>(),
        1
    );
    assert_eq!(broker.lock().unwrap().counters().dispatched, 1);
}

#[test]
fn invalidate_before_dispatch() {
    assert!(matches!(
        Broker::new(memory(), "demo", "other", "personal"),
        Err(Error::Denied)
    ));
    let mut b = Broker::new(memory(), "demo", "org", "personal").unwrap();
    let c = scope(Action::Create);
    for i in 0..9 {
        b.set_online(true);
        b.install(vec![grant(&c)]).unwrap();
        let h = b.authorize(&c, true).unwrap();
        let mut observed = c.clone();
        match i {
            0 => observed.session_generation += 1,
            1 => observed.destination_generation += 1,
            2 => observed.app_digest = [2; 32],
            3 => observed.audience = "other".into(),
            4 => b.revoke_all(),
            5 => b.set_online(false),
            6 => b.release(&h),
            7 => {}
            _ => b.lock(),
        }
        assert!(b.consume(&h, &observed, i != 7, Some(value(1))).is_err());
        assert!(matches!(
            b.consume(&h, &c, true, Some(value(1))),
            Err(Error::Spent)
        ));
    }
    assert_eq!(b.counters().dispatched, 0);
}

#[test]
fn no_capability_downgrade() {
    let mut b = Broker::new(memory(), "demo", "org", "personal").unwrap();
    for action in [Action::Sign(1), Action::Delegate(1)] {
        let x = scope(action);
        b.install(vec![grant(&x)]).unwrap();
        assert!(matches!(b.authorize(&x, true), Err(Error::Unsupported)));
    }
    let x = scope(Action::Create);
    b.install(vec![Grant {
        binding: x.clone(),
        expires: Instant::now(),
    }])
    .unwrap();
    assert!(matches!(b.authorize(&x, true), Err(Error::Expired)));
    b.install(vec![grant(&x)]).unwrap();
    for _ in 0..256 {
        b.authorize(&x, true).unwrap();
    }
    assert!(matches!(b.authorize(&x, true), Err(Error::RateLimited)));
    b.revoke_all();
    assert_eq!(b.counters().invalidated, 256);
}
