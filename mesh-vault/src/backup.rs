//! Trusted, offline, local snapshots. Read BACKUP.md before use.

#[cfg(unix)]
pub use local::{restore, snapshot};

#[cfg(unix)]
mod local {
    use crate::{
        contract::{Error, Provider, Reference, Secret},
        native::Native,
    };
    use rand::{rngs::OsRng, RngCore};
    use rusqlite::{
        backup::{Backup, StepResult},
        Connection, OpenFlags,
    };
    use sha2::{Digest, Sha256};
    use std::{
        fs::{self, File, OpenOptions},
        io::{self, ErrorKind},
        os::unix::fs::{MetadataExt, OpenOptionsExt},
        path::{Component, Path, PathBuf},
    };

    type Result<T> = std::result::Result<T, Error>;
    const SUFFIXES: [&str; 4] = ["", "-journal", "-wal", "-shm"];

    fn unavailable<T>(_: T) -> Error {
        Error::Unavailable
    }

    fn sibling(path: &Path, suffix: &str) -> PathBuf {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        name.into()
    }

    enum Role {
        Source,
        Standalone,
        New,
    }

    fn check(path: &Path, role: Role) -> Result<()> {
        let uid = rustix::process::geteuid().as_raw();
        let parent = path.parent().ok_or(Error::Denied)?;
        if !path.is_absolute()
            || path.components().any(|c| c == Component::ParentDir)
            || SUFFIXES[1..]
                .iter()
                .any(|s| path.as_os_str().as_encoded_bytes().ends_with(s.as_bytes()))
        {
            return Err(Error::Denied);
        }
        for dir in parent.ancestors() {
            let m = fs::symlink_metadata(dir).map_err(unavailable)?;
            if !m.is_dir() || (dir == parent && (m.uid() != uid || m.mode() & 0o077 != 0)) {
                return Err(Error::Denied);
            }
        }
        for suffix in SUFFIXES {
            let m = match fs::symlink_metadata(sibling(path, suffix)) {
                Ok(m) => m,
                Err(e)
                    if e.kind() == ErrorKind::NotFound
                        && (!suffix.is_empty() || matches!(role, Role::New)) =>
                {
                    continue
                }
                Err(_) => return Err(Error::Unavailable),
            };
            if matches!(role, Role::New) {
                return Err(Error::Conflict);
            }
            if (!suffix.is_empty() && matches!(role, Role::Standalone))
                || !m.is_file()
                || m.uid() != uid
                || m.mode() & 0o077 != 0
                || m.nlink() != 1
            {
                return Err(Error::Denied);
            }
        }
        Ok(())
    }

    struct Stage(PathBuf);

    impl Drop for Stage {
        fn drop(&mut self) {
            for suffix in SUFFIXES {
                let _ = fs::remove_file(sibling(&self.0, suffix));
            }
        }
    }

    impl Stage {
        fn new(dest: &Path) -> Result<(Self, File)> {
            check(dest, Role::New)?;
            let mut nonce = [0; 16];
            OsRng.try_fill_bytes(&mut nonce).map_err(unavailable)?;
            let path =
                dest.with_file_name(format!(".snapshot-{:032x}", u128::from_le_bytes(nonce)));
            check(&path, Role::New)?;
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .map_err(unavailable)?;
            Ok((Self(path), file))
        }

        fn digest(&self) -> Result<[u8; 32]> {
            check(&self.0, Role::Standalone)?;
            let mut hash = Sha256::new();
            io::copy(&mut File::open(&self.0).map_err(unavailable)?, &mut hash)
                .map_err(unavailable)?;
            Ok(hash.finalize().into())
        }

        fn verify(
            &self,
            namespace: &str,
            passphrase: Secret,
            intended: &[(Reference, u64)],
        ) -> Result<()> {
            if intended.is_empty() {
                return Err(Error::InvalidRequest);
            }
            check(&self.0, Role::Standalone)?;
            let db = connect(&self.0, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            let status: String = db
                .query_row("PRAGMA integrity_check(1)", [], |r| r.get(0))
                .map_err(unavailable)?;
            if status != "ok" {
                return Err(Error::Unavailable);
            }
            drop(db);
            let vault = Native::open(&self.0, namespace, passphrase)?;
            for (key, rev) in intended {
                if vault.revision(key)? != *rev {
                    return Err(Error::Conflict);
                }
            }
            Ok(())
        }

        fn publish(self, dest: &Path) -> Result<()> {
            File::open(&self.0)
                .and_then(|f| f.sync_all())
                .map_err(unavailable)?;
            check(dest, Role::New)?;
            let parent = File::open(dest.parent().ok_or(Error::Denied)?).map_err(unavailable)?;
            // Atomic create-if-absent. Never replace an existing directory entry.
            fs::hard_link(&self.0, dest).map_err(|e| match e.kind() {
                ErrorKind::AlreadyExists => Error::Conflict,
                _ => Error::Unavailable,
            })?;
            fs::remove_file(&self.0)
                .and_then(|_| parent.sync_all())
                .map_err(|_| Error::OutcomeUnknown)
        }
    }

    fn connect(path: &Path, flags: OpenFlags) -> Result<Connection> {
        let db = Connection::open_with_flags(path, flags | OpenFlags::SQLITE_OPEN_NOFOLLOW)
            .map_err(unavailable)?;
        db.execute_batch("PRAGMA trusted_schema=OFF;")
            .map_err(unavailable)?;
        Ok(db)
    }

    /// Capture a trusted Native database, verifying a nonempty list of live revisions.
    /// Protect the returned SHA-256 separately from the snapshot.
    pub fn snapshot(
        source: &Path,
        dest: &Path,
        namespace: &str,
        passphrase: Secret,
        intended: &[(Reference, u64)],
    ) -> Result<[u8; 32]> {
        check(source, Role::Source)?;
        let (stage, file) = Stage::new(dest)?;
        drop(file);
        {
            let src = connect(source, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            let mut dst = connect(&stage.0, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            let backup = Backup::new(&src, &mut dst).map_err(unavailable)?;
            if !matches!(backup.step(-1).map_err(unavailable)?, StepResult::Done) {
                return Err(Error::Unavailable);
            }
        }
        stage.verify(namespace, passphrase, intended)?;
        let digest = stage.digest()?;
        stage.publish(dest)?;
        Ok(digest)
    }

    /// Restore only to a new path, using independently trusted expectations.
    pub fn restore(
        snapshot: &Path,
        dest: &Path,
        expected_sha256: [u8; 32],
        namespace: &str,
        passphrase: Secret,
        intended: &[(Reference, u64)],
    ) -> Result<()> {
        check(snapshot, Role::Standalone)?;
        let (stage, mut file) = Stage::new(dest)?;
        io::copy(&mut File::open(snapshot).map_err(unavailable)?, &mut file)
            .map_err(unavailable)?;
        drop(file);
        // No SQLite parsing or key derivation until the private copy matches.
        if stage.digest()? != expected_sha256 {
            return Err(Error::Denied);
        }
        stage.verify(namespace, passphrase, intended)?;
        if stage.digest()? != expected_sha256 {
            return Err(Error::Denied);
        }
        stage.publish(dest)
    }
}
