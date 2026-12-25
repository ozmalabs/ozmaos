//! Cross-check the exact scope authorized by the controller at both boundaries.
use mesh_vault_policy::{fixture::Scenario, Operation, Principal};
use ozma_mesh_vault::{
    broker::*,
    contract::{Error, Reference, Secret},
    native::Native,
};
use std::time::{Duration, Instant};

#[test]
fn approved_replica_requires_independent_restore_evidence() {
    use mesh_vault_transport_trial::{process_snapshot_trial, Case};
    let helper = std::env::var_os("SNAPSHOT_PEER").unwrap();
    let helper = std::path::Path::new(&helper);
    use ozma_mesh_vault::{
        backup::{restore, snapshot},
        contract::Provider,
    };
    use std::{fs::File, os::unix::fs::PermissionsExt};
    const NS: &str = "mesh-100/tenant-200/v10";
    const MARKER: &[u8] = b"disposable-joined-replication-trial";
    let dir = || {
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    };
    let writer = dir();
    let replica = dir();
    let source = writer.path().join("active");
    let image = writer.path().join("image");
    let destination = replica.path().join("restored");
    let factor = || Secret::new(b"disposable-test-factor".to_vec()).unwrap();
    let item = mapped(&Scenario::personal()).unwrap().item;
    let deleted = Reference::parse("vault://v10/retired").unwrap();
    let mut native = Native::create(&source, NS, factor()).unwrap();
    native
        .put(&item, None, Secret::new(MARKER.to_vec()).unwrap())
        .unwrap();
    native.put(&deleted, None, factor()).unwrap();
    native.delete(&deleted, 1).unwrap();
    native.lock();
    drop(native);
    let expected = [(item.clone(), 1)];
    let digest = snapshot(&source, &image, NS, factor(), &expected).unwrap();
    let transfer = |case, path: &std::path::Path| {
        process_snapshot_trial(
            case,
            File::open(&image).unwrap(),
            File::create_new(path).unwrap(),
            helper,
        )
    };
    for case in [
        Case::NoGrant,
        Case::Revoked,
        Case::RevokedBeforeDispatch,
        Case::WrongPeer,
        Case::WrongName,
        Case::WrongAuthority,
    ] {
        let pending = tempfile::Builder::new().tempdir_in(replica.path()).unwrap();
        let path = pending.path().join("refused");
        assert!(transfer(case, &path).is_err());
        assert_eq!(path.metadata().unwrap().len(), 0);
    }
    let received = replica.path().join("staged");
    let file = File::options()
        .write(true)
        .create_new(true)
        .open(&received)
        .unwrap();
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .unwrap();
    let count =
        process_snapshot_trial(Case::Allowed, File::open(&image).unwrap(), file, helper).unwrap();
    assert_eq!(count, image.metadata().unwrap().len());
    assert!(!std::fs::read(&received)
        .unwrap()
        .windows(MARKER.len())
        .any(|w| w == MARKER));
    assert_eq!(
        restore(&received, &destination, [0; 32], NS, factor(), &expected),
        Err(Error::Denied)
    );
    assert!(!destination.exists());
    restore(&received, &destination, digest, NS, factor(), &expected).unwrap();
    let mut restored = Native::open(&destination, NS, factor()).unwrap();
    use ozma_mesh_vault::inventory::{verify, Entry, State};
    let inventory = [
        Entry {
            item: item.clone(),
            revision: 1,
            state: State::Live,
        },
        Entry {
            item: deleted.clone(),
            revision: 2,
            state: State::Retired,
        },
    ];
    assert_eq!(verify(&restored, NS, &inventory[..1]), Err(Error::Denied));
    verify(&restored, NS, &inventory).unwrap();
    assert!(restored.get(&item, 1).unwrap().expose() == MARKER);
    assert_eq!(restored.put(&deleted, None, factor()), Err(Error::Conflict));
    restored.lock();
}

fn mapped(s: &Scenario) -> Option<Binding> {
    let user = s.context.identity?;
    let Principal::User(id) = user.principal else {
        return None;
    };
    if s.decide().ok()? != Operation::Use {
        return None;
    }
    let r = s.request;
    Some(Binding {
        mesh: format!("mesh-{}", r.scope.mesh),
        tenant: format!("tenant-{}", r.scope.tenant),
        principal: format!("user-{id}"),
        device: format!("device-{}", user.device),
        session_generation: user.generation,
        app_digest: [1; 32],
        instance: [2; 16],
        destination_id: [3; 16],
        item: Reference::parse(&format!("vault://v{}/i{}", r.scope.vault, r.item)).ok()?,
        purpose: format!("purpose-{}", r.purpose),
        audience: format!("audience-{}", r.audience),
        destination_generation: r.destination_generation,
        action: Action::Deliver(r.revision),
    })
}

#[test]
fn authenticated_transport_to_encrypted_store() {
    use mesh_vault_transport_trial::{trial, Case};
    use std::sync::{Arc, Mutex};
    let mut temp = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let dir = temp.tempdir().unwrap();
    let native = Native::create(
        &dir.path().join("db"),
        "mesh-100/tenant-200/v10",
        Secret::new(vec![1; 32]).unwrap(),
    )
    .unwrap();
    let mut broker = Broker::new(native, "mesh-100", "tenant-200", "v10").unwrap();
    let expected = mapped(&Scenario::personal()).unwrap();
    let mut create = expected.clone();
    create.action = Action::Create;
    let grant = |binding| Grant {
        binding,
        expires: Instant::now() + Duration::from_secs(60),
    };
    broker.install(vec![grant(create.clone())]).unwrap();
    let write = broker.authorize(&create, true).unwrap();
    broker
        .consume(
            &write,
            &create,
            true,
            Some(Secret::new(b"test-only".to_vec()).unwrap()),
        )
        .unwrap();
    let shared = Arc::new(Mutex::new(broker));
    for (case, local) in [
        (Case::Allowed, false),
        (Case::NoGrant, true),
        (Case::WrongPeer, true),
        (Case::WrongAuthority, true),
        (Case::WrongName, true),
        (Case::Revoked, true),
        (Case::RevokedBeforeDispatch, true),
        (Case::Allowed, true),
    ] {
        shared
            .lock()
            .unwrap()
            .install(if local {
                vec![grant(expected.clone())]
            } else {
                vec![]
            })
            .unwrap();
        let server = shared.clone();
        let result = trial(case, move |s| {
            assert_eq!(case, Case::Allowed);
            let binding = mapped(s).unwrap();
            let mut b = server.lock().unwrap();
            let Ok(handle) = b.authorize(&binding, true) else {
                return false;
            };
            let verified = matches!(b.consume(&handle,&binding,mapped(s).as_ref()==Some(&binding),None),Ok(Outcome::Delivered(v)) if v.expose()==b"test-only");
            assert!(matches!(
                b.consume(&handle, &binding, true, None),
                Err(Error::Spent)
            ));
            verified
        });
        assert_eq!(result, case == Case::Allowed && local);
    }
    assert_eq!(shared.lock().unwrap().counters().dispatched, 2);
}

#[test]
fn controller_and_store_must_both_authorize() {
    let mut temp = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let root = temp.tempdir().unwrap();
    let store = Native::create(
        &root.path().join("test.db"),
        "mesh-100/tenant-200/v10",
        Secret::new(vec![1; 32]).unwrap(),
    )
    .unwrap();
    let mut broker = Broker::new(store, "mesh-100", "tenant-200", "v10").unwrap();
    let expected = mapped(&Scenario::personal()).unwrap();
    assert!(mapped(&Scenario::service()).is_none());
    let mut create = expected.clone();
    create.action = Action::Create;
    let grant = |binding: Binding| Grant {
        binding,
        expires: Instant::now() + Duration::from_secs(30),
    };
    broker.install(vec![grant(create.clone())]).unwrap();
    let seed = broker.authorize(&create, true).unwrap();
    broker
        .consume(
            &seed,
            &create,
            true,
            Some(Secret::new(vec![42; 32]).unwrap()),
        )
        .unwrap();
    assert!(matches!(
        broker.authorize(&expected, true),
        Err(Error::Denied)
    ));
    for case in 0..8 {
        let mut s = Scenario::personal();
        let scope = mapped(&s).unwrap();
        broker.install(vec![grant(scope.clone())]).unwrap();
        let handle = broker.authorize(&scope, true).unwrap();
        match case {
            0 => s.context.serving_authority = None,
            1 => s.policy.revoke(s.grant.subject.device).unwrap(),
            2 => s.context.now = s.grant.expires,
            3 => s.context.unlocked = false,
            4 => s.request.audience += 1,
            5 => s.request.scope.tenant += 1,
            6 => s.request.destination_generation += 1,
            _ => {}
        }
        let outcome = broker.consume(&handle, &scope, mapped(&s).as_ref() == Some(&scope), None);
        if case == 7 {
            assert!(matches!(outcome, Ok(Outcome::Delivered(v)) if v.expose()==[42;32]));
        } else {
            assert!(matches!(outcome, Err(Error::Denied)));
        }
        assert!(matches!(
            broker.consume(&handle, &scope, true, None),
            Err(Error::Spent)
        ));
    }
    assert_eq!(broker.counters().dispatched, 2);
}
