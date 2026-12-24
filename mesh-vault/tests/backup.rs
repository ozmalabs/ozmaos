#![cfg(unix)]

use ozma_mesh_vault::{
    backup::{restore, snapshot},
    contract::{Error, Provider, Reference, Secret},
    native::Native,
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
};

const NS: &str = "mesh/test/fixture";
const MARKER: &[u8] = b"synthetic-snapshot-marker-only";
fn pass() -> Secret {
    Secret::new(b"synthetic-local-test-factor".to_vec()).unwrap()
}
fn private() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}
fn key() -> Reference {
    Reference::parse("vault://fixture/one").unwrap()
}

#[test]
fn captures_committed_wal_and_preserves_ciphertext_and_deletion() {
    let dir = private();
    let source = dir.path().join("live");
    let image = dir.path().join("copy");
    let dest = dir.path().join("restored");
    let mut db = Native::create(&source, NS, pass()).unwrap();
    let wal = rusqlite::Connection::open(&source).unwrap();
    wal.execute_batch("PRAGMA journal_mode=WAL;").unwrap();
    db.put(&key(), None, Secret::new(MARKER.to_vec()).unwrap())
        .unwrap();
    let retired = Reference::parse("vault://fixture/retired").unwrap();
    db.put(&retired, None, pass()).unwrap();
    db.delete(&retired, 1).unwrap();
    assert!(dir.path().join("live-wal").metadata().unwrap().len() > 0);
    let expected = [(key(), 1)];
    let digest = snapshot(&source, &image, NS, pass(), &expected).unwrap();
    drop(db);
    drop(wal);
    let bytes = fs::read(&image).unwrap();
    assert_eq!(digest, <[u8; 32]>::from(Sha256::digest(&bytes)));
    assert!(!bytes.windows(MARKER.len()).any(|w| w == MARKER));
    assert_eq!(
        snapshot(&source, &image, NS, pass(), &expected),
        Err(Error::Conflict)
    );
    restore(&image, &dest, digest, NS, pass(), &expected).unwrap();
    for path in [&image, &dest] {
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        assert!(fs::read(path).unwrap() == bytes);
    }
    assert_eq!(
        restore(&image, &dest, digest, NS, pass(), &expected),
        Err(Error::Conflict)
    );
    let mut restored = Native::open(&dest, NS, pass()).unwrap();
    assert!(restored.get(&key(), 1).unwrap().expose() == MARKER);
    assert_eq!(restored.put(&retired, None, pass()), Err(Error::Conflict));
}

#[test]
fn independent_checks_reject_stale_mismatched_interrupted_and_tampered_images() {
    let dir = private();
    let source = dir.path().join("live");
    let image = dir.path().join("copy");
    let dest = dir.path().join("restored");
    let mut db = Native::create(&source, NS, pass()).unwrap();
    db.put(&key(), None, pass()).unwrap();
    let expected = [(key(), 1)];
    let digest = snapshot(&source, &image, NS, pass(), &expected).unwrap();
    db.put(&key(), Some(1), pass()).unwrap();
    drop(db);
    assert_eq!(
        snapshot(&source, &dest, NS, pass(), &expected),
        Err(Error::Conflict)
    );
    assert_eq!(
        restore(&image, &dest, digest, NS, pass(), &[(key(), 2)]),
        Err(Error::Conflict)
    );
    assert!(restore(
        &image,
        &dest,
        digest,
        "mesh/other/fixture",
        pass(),
        &expected
    )
    .is_err());
    assert!(restore(
        &image,
        &dest,
        digest,
        NS,
        Secret::new(MARKER.to_vec()).unwrap(),
        &expected
    )
    .is_err());
    assert_eq!(
        restore(&image, &dest, digest, NS, pass(), &[]),
        Err(Error::InvalidRequest)
    );
    assert_eq!(
        restore(&image, &dest, [0; 32], NS, pass(), &expected),
        Err(Error::Denied)
    );
    let mut bytes = fs::read(&image).unwrap();
    bytes[0] ^= 1;
    fs::write(&image, &bytes).unwrap();
    assert_eq!(
        restore(&image, &dest, digest, NS, pass(), &expected),
        Err(Error::Denied)
    );
    bytes[0] ^= 1;
    fs::write(&image, &bytes[..100]).unwrap();
    assert_eq!(
        restore(&image, &dest, digest, NS, pass(), &expected),
        Err(Error::Denied)
    );
    assert!(!dest.exists());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
}

#[test]
fn refuses_unsafe_paths_and_interrupted_destination() {
    let dir = private();
    let image = dir.path().join("copy");
    let dest = dir.path().join("new");
    let check = || restore(&image, &dest, [0; 32], NS, pass(), &[(key(), 1)]);
    fs::write(&image, b"synthetic").unwrap();
    fs::set_permissions(&image, fs::Permissions::from_mode(0o600)).unwrap();
    let sidecar = dir.path().join("new-journal");
    fs::write(&sidecar, b"interrupted").unwrap();
    assert_eq!(check(), Err(Error::Conflict));
    assert_eq!(fs::read(&sidecar).unwrap(), b"interrupted");
    fs::remove_file(sidecar).unwrap();
    symlink(&image, &dest).unwrap();
    assert_eq!(check(), Err(Error::Conflict));
    fs::remove_file(&dest).unwrap();
    fs::hard_link(&image, &dest).unwrap();
    assert_eq!(check(), Err(Error::Denied));
    fs::remove_file(&dest).unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(check(), Err(Error::Denied));
}
