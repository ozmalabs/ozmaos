use ozma_mesh_vault::{
    contract::{Error, Provider, Reference, Secret},
    memory::Memory,
    native::Native,
    routing::{Capabilities, Operation::*, Registry, Route},
};

const A: Route<'static> = Route {
    namespace: "mesh/tenant/demo",
    provider: "a",
    generation: 5,
};
const B: Route<'static> = Route { provider: "b", ..A };
const FULL: Capabilities = Capabilities::FULL;
fn memory() -> Memory {
    Memory::new("mesh", "tenant", "demo").unwrap()
}
fn key() -> Reference {
    Reference::parse("vault://demo/item").unwrap()
}
fn value() -> Secret {
    Secret::new(b"synthetic".to_vec()).unwrap()
}

fn lifecycle(backend: impl Provider + 'static) {
    let mut r = Registry::default();
    r.register(A, 10, FULL, backend, 1).unwrap();
    let k = key();
    assert_eq!(r.put(A, &k, None, value(), 2), Ok(1));
    assert_eq!(r.put(A, &k, None, value(), 2), Err(Error::Conflict));
    assert_eq!(r.put(A, &k, Some(1), value(), 3), Ok(2));
    assert_eq!(r.revision(A, &k, 3), Ok(2));
    assert_eq!(r.get(A, &k, 1, 3).err(), Some(Error::Unavailable));
    assert_eq!(r.get(A, &k, 2, 3).unwrap().expose(), b"synthetic");
    assert_eq!(r.put(A, &k, Some(1), value(), 3), Err(Error::Conflict));
    assert_eq!(r.delete(A, &k, 1, 3), Err(Error::Conflict));
    r.delete(A, &k, 2, 4).unwrap();
    assert_eq!(r.revision(A, &k, 4), Err(Error::Unavailable));
    assert_eq!(r.put(A, &k, None, value(), 4), Err(Error::Conflict));
    r.lock(A, 5).unwrap();
    assert_eq!(r.revision(A, &k, 5), Err(Error::Locked));
}

#[test]
fn same_contract_for_memory_and_synthetic_native() {
    lifecycle(memory());
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let dir = builder.tempdir().unwrap();
    lifecycle(Native::create(&dir.path().join("demo.db"), A.namespace, value()).unwrap());
}

#[test]
fn exact_identity_and_no_fallback() {
    let mut r = Registry::default();
    let other = Route {
        namespace: "mesh/other/demo",
        ..A
    };
    assert_eq!(r.register(other, 10, FULL, memory(), 1), Err(Error::Denied));
    for bad in [
        Route { generation: 0, ..A },
        Route {
            namespace: "mesh/demo",
            ..A
        },
        Route { provider: "*", ..A },
    ] {
        assert_eq!(
            r.register(bad, 10, FULL, memory(), 1),
            Err(Error::InvalidRequest)
        );
    }
    r.register(A, 10, FULL, memory(), 1).unwrap();
    r.register(B, 20, FULL, memory(), 1).unwrap();
    r.put(B, &key(), None, value(), 2).unwrap();
    for missing in [
        other,
        Route {
            namespace: "other/tenant/demo",
            ..A
        },
        Route {
            provider: "aa",
            ..A
        },
    ] {
        assert_eq!(r.revision(missing, &key(), 2), Err(Error::Unavailable));
    }
    let wrong = Reference::parse("vault://demo.other/item").unwrap();
    assert_eq!(r.put(A, &wrong, None, value(), 2), Err(Error::Denied));
    assert_eq!(r.get(A, &key(), 1, 2).err(), Some(Error::Unavailable));
    r.lock(A, 3).unwrap();
    assert_eq!(r.get(A, &key(), 1, 3).err(), Some(Error::Locked));
    assert_eq!(r.revision(B, &key(), 3), Ok(1));
}

#[test]
fn checks_generation_and_deadline_again_at_dispatch() {
    let mut r = Registry::default();
    assert_eq!(r.register(A, 1, FULL, memory(), 1), Err(Error::Expired));
    r.register(A, 10, FULL, memory(), 1).unwrap();
    r.negotiate(A, Create, 9).unwrap();
    assert_eq!(r.put(A, &key(), None, value(), 10), Err(Error::Expired));
    for generation in [4, 5] {
        assert_eq!(
            r.register(Route { generation, ..A }, 20, FULL, memory(), 11),
            Err(Error::Conflict)
        );
    }
    let next = Route { generation: 6, ..A };
    r.register(next, 20, FULL, memory(), 11).unwrap();
    r.negotiate(next, Create, 11).unwrap();
    r.register(Route { generation: 7, ..A }, 20, FULL, memory(), 12)
        .unwrap();
    for generation in [5, 6, 8] {
        assert_eq!(
            r.put(Route { generation, ..A }, &key(), None, value(), 12),
            Err(Error::Revoked)
        );
    }
}

#[test]
fn missing_revision_semantics_never_downgrade() {
    for caps in [
        Capabilities {
            revision: false,
            ..FULL
        },
        Capabilities {
            exact_revisions: false,
            ..FULL
        },
    ] {
        let mut r = Registry::default();
        r.register(A, 10, caps, memory(), 1).unwrap();
        r.register(B, 10, FULL, memory(), 1).unwrap();
        for op in [Revision, Get, Create, Update, Delete] {
            assert_eq!(r.negotiate(A, op, 2), Err(Error::Unsupported));
        }
        assert_eq!(r.put(A, &key(), None, value(), 2), Err(Error::Unsupported));
        assert_eq!(r.revision(B, &key(), 2), Err(Error::Unavailable));
        r.lock(A, 2).unwrap();
    }
}

#[test]
fn operation_specific_checks_and_zero_revisions() {
    let mut r = Registry::default();
    let caps = Capabilities {
        revision: true,
        exact_revisions: true,
        create: true,
        ..Default::default()
    };
    r.register(A, 10, caps, memory(), 1).unwrap();
    assert_eq!(r.put(A, &key(), None, value(), 2), Ok(1));
    assert_eq!(
        r.put(A, &key(), Some(1), value(), 2),
        Err(Error::Unsupported)
    );
    assert_eq!(r.get(A, &key(), 1, 2).err(), Some(Error::Unsupported));
    assert_eq!(r.delete(A, &key(), 1, 2), Err(Error::Unsupported));
    assert_eq!(r.lock(A, 2), Err(Error::Unsupported));
    assert_eq!(r.revision(A, &key(), 2), Ok(1));
    r.register(
        B,
        10,
        Capabilities {
            create: false,
            ..FULL
        },
        memory(),
        2,
    )
    .unwrap();
    assert_eq!(r.put(B, &key(), None, value(), 2), Err(Error::Unsupported));
    assert_eq!(
        r.put(B, &key(), Some(0), value(), 2),
        Err(Error::InvalidRequest)
    );
    assert_eq!(r.get(B, &key(), 0, 2).err(), Some(Error::InvalidRequest));
    assert_eq!(r.delete(B, &key(), 0, 2), Err(Error::InvalidRequest));
}
