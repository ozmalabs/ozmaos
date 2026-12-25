use ozma_mesh_vault::{
    contract::{Error, Provider, Reference, Secret},
    inventory::{
        verify, Entry,
        State::{self, Live, Retired},
    },
    native::Native,
};
use rusqlite::Connection;

const NS: &str = "mesh/tenant/demo";

fn entry(name: &str, revision: u64, state: State) -> Entry {
    Entry {
        item: Reference::parse(&format!("vault://demo/{name}")).unwrap(),
        revision,
        state,
    }
}

fn synthetic() -> Secret {
    Secret::new(b"synthetic".to_vec()).unwrap()
}

#[test]
fn exact_inventory_includes_authenticated_deletes() {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = dir.path().join("store");
    let mut store = Native::create(&path, NS, synthetic()).unwrap();
    verify(&store, NS, &[]).unwrap();
    let expected = [entry("z", 2, Retired), entry("a", 2, Live)];
    for item in &expected {
        store.put(&item.item, None, synthetic()).unwrap();
    }
    store.put(&expected[1].item, Some(1), synthetic()).unwrap();
    store.delete(&expected[0].item, 1).unwrap();
    verify(&store, NS, &expected).unwrap();
    assert!(verify(&store, "mesh/other/demo", &expected).is_err());
    assert!(verify(&store, NS, &expected[..1]).is_err());
    assert!(verify(&store, NS, &expected[1..]).is_err());
    for bad in [
        vec![
            entry("z", 2, Retired),
            entry("a", 2, Live),
            entry("x", 1, Live),
        ],
        vec![
            entry("z", 2, Retired),
            entry("a", 2, Live),
            entry("a", 2, Live),
        ],
        vec![entry("z", 2, Live), entry("a", 2, Live)],
        vec![entry("z", 3, Retired), entry("a", 2, Live)],
        vec![entry("z", 2, Retired), entry("a", 1, Live)],
        vec![entry("z", 2, Retired), entry("a", 2, Retired)],
    ] {
        assert!(verify(&store, NS, &bad).is_err());
    }
    let db = Connection::open(&path).unwrap();
    for change in [
        "DELETE FROM versions WHERE item='vault://demo/z' AND rev=2",
        "DELETE FROM versions WHERE item='vault://demo/z'",
        "DELETE FROM versions WHERE item='vault://demo/a' AND rev=1",
        "UPDATE versions SET wrapped=zeroblob(60) WHERE rev=1",
        "UPDATE versions SET payload=zeroblob(28) WHERE item='vault://demo/z' AND rev=2",
    ] {
        db.execute_batch("CREATE TEMP TABLE saved AS SELECT * FROM versions")
            .unwrap();
        db.execute(change, []).unwrap();
        assert!(verify(&store, NS, &expected).is_err());
        db.execute_batch(
            "DELETE FROM versions; INSERT INTO versions SELECT * FROM saved; DROP TABLE saved",
        )
        .unwrap();
    }
    verify(&store, NS, &expected).unwrap();
    store.lock();
    assert_eq!(verify(&store, NS, &expected), Err(Error::Locked));
}
