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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&copy, fs::Permissions::from_mode(0o600)).unwrap();
    }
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

#[test]
fn rewrap_invalidates_every_other_unlock() {
    let dir = private_dir();
    let path = dir.path().join("store");
    let mut stale = Native::create(&path, SCOPE, secret(PASS)).unwrap();
    let mut active = Native::open(&path, SCOPE, secret(PASS)).unwrap();
    stale.put(&key(), None, secret(VALUE)).unwrap();
    assert_eq!(active.revision(&key()), Ok(1));
    active.rewrap(secret("synthetic-new")).unwrap();
    assert_eq!(stale.revision(&key()), Err(Error::Locked));
    assert_eq!(stale.get(&key(), 1).err(), Some(Error::Locked));
    assert_eq!(stale.put(&key(), Some(1), secret(PASS)), Err(Error::Locked));
    assert_eq!(stale.delete(&key(), 1), Err(Error::Locked));
    assert_eq!(stale.rewrap(secret(PASS)), Err(Error::Locked));
    assert_eq!(active.put(&key(), Some(1), secret(VALUE)), Ok(2));
    assert_eq!(stale.get(&key(), 2).err(), Some(Error::Locked));
    let fresh = Native::open(&path, SCOPE, secret("synthetic-new")).unwrap();
    assert_eq!(fresh.get(&key(), 2).unwrap().expose(), VALUE.as_bytes());
    Connection::open(&path)
        .unwrap()
        .execute("UPDATE vault SET salt=zeroblob(16)", [])
        .unwrap();
    assert_eq!(fresh.revision(&key()), Err(Error::Locked));
    assert_eq!(active.delete(&key(), 2), Err(Error::Locked));
}

#[cfg(unix)]
#[test]
fn private_paths_and_link_rejection() {
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    let dir = private_dir();
    let parent = dir.path().join("private");
    fs::create_dir(&parent).unwrap();
    let path = parent.join("store");
    let chmod = |p: &std::path::Path, mode| {
        fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap()
    };
    chmod(&parent, 0o750);
    assert_eq!(
        Native::create(&path, SCOPE, secret(PASS)).err(),
        Some(Error::Denied)
    );
    assert!(!path.exists());
    chmod(&parent, 0o700);
    let alias = dir.path().join("alias");
    symlink(&parent, &alias).unwrap();
    assert_eq!(
        Native::create(&alias.join("store"), SCOPE, secret(PASS)).err(),
        Some(Error::Denied)
    );
    let mut vault = Native::create(&path, SCOPE, secret(PASS)).unwrap();
    assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
    let denied = |p: &std::path::Path| {
        assert_eq!(
            Native::open(p, SCOPE, secret(PASS)).err(),
            Some(Error::Denied)
        )
    };
    denied(&alias.join("store"));
    chmod(&parent, 0o701);
    denied(&path);
    chmod(&parent, 0o700);
    chmod(&path, 0o640);
    denied(&path);
    assert_eq!(vault.put(&key(), None, secret(VALUE)), Err(Error::Denied));
    chmod(&path, 0o600);
    let link = parent.join("link");
    fs::hard_link(&path, &link).unwrap();
    denied(&path);
    denied(&link);
    assert_eq!(vault.rewrap(secret(PASS)), Err(Error::Denied));
    fs::remove_file(link).unwrap();
    for name in ["link", "store-wal", "store-shm", "store-journal"] {
        let link = parent.join(name);
        symlink(&path, &link).unwrap();
        if name == "link" {
            denied(&link);
        } else {
            denied(&path);
        }
        fs::remove_file(link).unwrap();
    }
    vault.put(&key(), None, secret(VALUE)).unwrap();
    fs::rename(&path, parent.join("original")).unwrap();
    fs::copy(parent.join("original"), &path).unwrap();
    assert_eq!(vault.revision(&key()), Err(Error::Denied));
}

#[cfg(unix)]
#[test]
fn crash_and_reopen() {
    use std::{os::unix::process::ExitStatusExt, process::Command};
    const CHILD: &str = "OZV_SYNTHETIC_CRASH_DIRECTORY";
    if let Some(dir) = std::env::var_os(CHILD) {
        let path = std::path::PathBuf::from(dir).join("store");
        let mut vault = Native::create(&path, SCOPE, secret(PASS)).unwrap();
        vault.put(&key(), None, secret(VALUE)).unwrap();
        vault.rewrap(secret("synthetic-new")).unwrap();
        vault
            .put(&key(), Some(1), secret("synthetic-committed"))
            .unwrap();
        // Force dirty pages out before death, without adding provider failpoints.
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "PRAGMA cache_size=2; BEGIN IMMEDIATE;
            UPDATE versions SET payload=zeroblob(1048576) WHERE rev=2;
            UPDATE vault SET wrapped=zeroblob(60);",
        )
        .unwrap();
        conn.cache_flush().unwrap();
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::KILL)
            .unwrap();
        unreachable!();
    }
    let dir = private_dir();
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash_and_reopen"])
        .env(CHILD, dir.path())
        .status()
        .unwrap();
    assert_eq!(
        status.signal(),
        Some(rustix::process::Signal::KILL.as_raw())
    );
    assert!(dir.path().join("store-journal").metadata().unwrap().len() > 512);
    let path = dir.path().join("store");
    let mut vault = Native::open(&path, SCOPE, secret("synthetic-new")).unwrap();
    assert_eq!(
        vault.get(&key(), 2).unwrap().expose(),
        b"synthetic-committed"
    );
    assert_eq!(vault.put(&key(), Some(2), secret(VALUE)), Ok(3));
    assert_eq!(
        Native::open(&path, SCOPE, secret(PASS)).err(),
        Some(Error::Denied)
    );
}
