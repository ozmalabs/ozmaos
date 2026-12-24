use ozma_mesh_vault::{
    contract::{Error, Provider, Reference, Secret},
    native::Native,
};
use rusqlite::Connection;
use std::{
    fs,
    sync::{Arc, Barrier},
    thread,
};

const SCOPE: &str = "demo/alpha/local";
const PASS: &str = "synthetic-unlock-marker-177";
const VALUE: &str = "synthetic-item-marker-381";
fn secret(s: &str) -> Secret {
    Secret::new(s.as_bytes().to_vec()).unwrap()
}
fn key() -> Reference {
    Reference::parse("vault://local/example").unwrap()
}
fn private_dir() -> tempfile::TempDir {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    builder.tempdir().unwrap()
}

#[test]
fn restart_lock_scope_rewrap_and_tombstone() {
    let dir = private_dir();
    let path = dir.path().join("store");
    for scope in ["demo/alpha", "demo//local", "demo/alpha/LOCAL", "a/b/c/d"] {
        assert!(matches!(
            Native::create(&path, scope, secret(PASS)),
            Err(Error::InvalidRequest)
        ));
    }
    let mut vault = Native::create(&path, SCOPE, secret(PASS)).unwrap();
    assert_eq!(vault.namespace(), SCOPE);
    let other = Reference::parse("vault://local2/example").unwrap();
    assert_eq!(vault.put(&other, None, secret(VALUE)), Err(Error::Denied));
    assert_eq!(vault.put(&key(), None, secret(VALUE)), Ok(1));
    vault.lock();
    assert_eq!(vault.get(&key(), 1).err(), Some(Error::Locked));
    assert_eq!(vault.rewrap(secret(PASS)), Err(Error::Locked));
    drop(vault);
    assert!(matches!(
        Native::open(&path, "demo/beta/local", secret(PASS)),
        Err(Error::Denied)
    ));
    let mut vault = Native::open(&path, SCOPE, secret(PASS)).unwrap();
    assert_eq!(vault.namespace(), SCOPE);
    vault.rewrap(secret("synthetic-replacement")).unwrap();
    drop(vault);
    assert!(matches!(
        Native::open(&path, SCOPE, secret(PASS)),
        Err(Error::Denied)
    ));
    let reopen = || Native::open(&path, SCOPE, secret("synthetic-replacement")).unwrap();
    let mut vault = reopen();
    assert_eq!(vault.get(&key(), 1).unwrap().expose(), VALUE.as_bytes());
    assert_eq!(vault.delete(&key(), 2), Err(Error::Conflict));
    vault.delete(&key(), 1).unwrap();
    drop(vault);
    let mut vault = reopen();
    assert!(vault.get(&key(), 1).is_err());
    for expected in [None, Some(1), Some(2)] {
        assert_eq!(
            vault.put(&key(), expected, secret(VALUE)),
            Err(Error::Conflict)
        );
    }
}

#[test]
fn two_writers_one_commit() {
    let dir = private_dir();
    let path = dir.path().join("store");
    let mut a = Native::create(&path, SCOPE, secret(PASS)).unwrap();
    let b = Native::open(&path, SCOPE, secret(PASS)).unwrap();
    a.put(&key(), None, secret(VALUE)).unwrap();
    let gate = Arc::new(Barrier::new(2));
    let handles = [a, b].map(|mut vault| {
        let gate = gate.clone();
        thread::spawn(move || {
            gate.wait();
            vault.put(&key(), Some(1), secret("synthetic-update"))
        })
    });
    let results = handles.map(|h| h.join().unwrap());
    assert!(results.contains(&Ok(2)) && results.contains(&Err(Error::Conflict)));
    let vault = Native::open(&path, SCOPE, secret(PASS)).unwrap();
    assert!(vault.get(&key(), 1).is_err());
    assert_eq!(vault.get(&key(), 2).unwrap().expose(), b"synthetic-update");
}

#[test]
fn ciphertext_only_and_reject_corrupt_latest() {
    let dir = private_dir();
    let path = dir.path().join("store");
    let mut vault = Native::create(&path, SCOPE, secret(PASS)).unwrap();
    drop(vault);
    let sql = Connection::open(&path).unwrap();
    sql.execute_batch("PRAGMA journal_mode=WAL;").unwrap();
    vault = Native::open(&path, SCOPE, secret(PASS)).unwrap();
    vault.put(&key(), None, secret(VALUE)).unwrap();
    vault.put(&key(), Some(1), secret(VALUE)).unwrap();
    let copy = dir.path().join("snapshot");
    sql.execute("VACUUM INTO ?1", [copy.to_str().unwrap()])
        .unwrap();
    assert!(dir.path().join("store-wal").metadata().unwrap().len() > 0);
    for entry in fs::read_dir(dir.path()).unwrap() {
        let bytes = fs::read(entry.unwrap().path()).unwrap();
        for marker in [PASS, VALUE] {
            assert!(!bytes.windows(marker.len()).any(|w| w == marker.as_bytes()));
        }
    }
    assert_eq!(
        Native::open(&copy, SCOPE, secret(PASS))
            .unwrap()
            .get(&key(), 2)
            .unwrap()
            .expose(),
        VALUE.as_bytes()
    );
    for change in [
        "rev=3",
        "item='vault://local/renamed'",
        "wrapped=zeroblob(60)",
        "payload=zeroblob(length(payload))",
    ] {
        sql.execute_batch(&format!(
            "SAVEPOINT mutate; UPDATE versions SET {change} WHERE rev=2; RELEASE mutate;"
        ))
        .unwrap();
        let target = if change.starts_with("item") {
            Reference::parse("vault://local/renamed").unwrap()
        } else {
            key()
        };
        assert!(vault.revision(&target).is_err());
        assert!(vault.put(&target, Some(2), secret(VALUE)).is_err());
        sql.execute_batch("DELETE FROM versions; ").unwrap();
        vault.put(&key(), None, secret(VALUE)).unwrap();
        vault.put(&key(), Some(1), secret(VALUE)).unwrap();
    }
}
