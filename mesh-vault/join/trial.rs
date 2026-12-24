//! Cross-check the exact scope authorized by the controller at both boundaries.
use mesh_vault_policy::{fixture::Scenario, Operation, Principal};
use ozma_mesh_vault::{
    broker::*,
    contract::{Error, Reference, Secret},
    native::Native,
};
use std::time::{Duration, Instant};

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
