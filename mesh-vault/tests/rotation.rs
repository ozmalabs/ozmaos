#![cfg(unix)]
use ozma_mesh_vault::{
    contract::{Error, Provider, Reference, Secret},
    native::Native,
};
use rusqlite::Connection;
use std::os::unix::fs::PermissionsExt;
const NS: &str = "mesh/test/private";
fn marker(n: u8) -> Secret {
    Secret::new(vec![n; 32]).unwrap()
}
fn rows(db: &Connection) -> Vec<(Vec<u8>, Vec<u8>)> {
    db.prepare("SELECT wrapped,payload FROM versions ORDER BY item,rev")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
#[test]
fn rotate_all_versions_or_none() {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let path = dir.path().join("db");
    let a = Reference::parse("vault://private/a").unwrap();
    let b = Reference::parse("vault://private/b").unwrap();
    let mut store = Native::create(&path, NS, marker(1)).unwrap();
    store.put(&a, None, marker(2)).unwrap();
    store.put(&a, Some(1), marker(3)).unwrap();
    store.put(&b, None, marker(4)).unwrap();
    store.delete(&b, 1).unwrap();
    let stale = Native::open(&path, NS, marker(1)).unwrap();
    let db = Connection::open(&path).unwrap();
    let before = rows(&db);
    // Fail on a later row and ensure earlier changes also roll back.
    db.execute(
        "UPDATE versions SET payload=zeroblob(length(payload)) WHERE item=?1 AND rev=2",
        [b.as_str()],
    )
    .unwrap();
    let damaged = rows(&db);
    assert!(store.rotate_keys(marker(5)).is_err());
    assert_eq!(rows(&db), damaged);
    assert_eq!(stale.revision(&a), Ok(2));
    db.execute(
        "UPDATE versions SET payload=?1 WHERE item=?2 AND rev=2",
        rusqlite::params![before[3].1, b.as_str()],
    )
    .unwrap();
    assert_eq!(store.rotate_keys(marker(5)), Ok(4));
    let after = rows(&db);
    assert_eq!(after.len(), 4);
    assert!(before
        .iter()
        .zip(after)
        .all(|(x, y)| x.0 != y.0 && x.1 != y.1));
    assert_eq!(stale.revision(&a), Err(Error::Locked));
    assert!(Native::open(&path, NS, marker(1)).is_err());
    let mut reopened = Native::open(&path, NS, marker(5)).unwrap();
    assert!(reopened.get(&a, 2).unwrap().expose() == [3; 32]);
    assert_eq!(reopened.put(&b, None, marker(6)), Err(Error::Conflict));
    assert_eq!(reopened.put(&a, Some(2), marker(7)), Ok(3));
    assert_eq!(store.revision(&a), Ok(3));
}
