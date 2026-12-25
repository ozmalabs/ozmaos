//! Synthetic-only local provider. See NATIVE.md for trust assumptions.
use crate::contract::{identifier, Error, Provider, Reference, Secret, MAX_SECRET};
use aes_gcm::{aead::AeadInPlace, Aes256Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::{rngs::OsRng, RngCore};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use std::{
    fs::OpenOptions,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

type Bytes = Zeroizing<Vec<u8>>;
type Result<T> = std::result::Result<T, Error>;
const FORMAT: &str = "mesh-vault/v2/epoch-1";
const OVERHEAD: usize = 12 + 16;
const HEADER: &str =
    "SELECT salt,wrapped FROM vault WHERE id=1 AND length(salt)=16 AND length(wrapped)=60";

fn db(_: rusqlite::Error) -> Error {
    Error::Unavailable
}

fn random(n: usize) -> Result<Bytes> {
    let mut bytes = Zeroizing::new(vec![0; n]);
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| Error::Unavailable)?;
    Ok(bytes)
}

fn derive(pass: Secret, salt: &[u8]) -> Result<Bytes> {
    let params = Params::new(65536, 3, 1, Some(32)).map_err(|_| Error::Unavailable)?;
    let mut key = Zeroizing::new(vec![0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pass.expose(), salt, &mut key)
        .map_err(|_| Error::Unavailable)?;
    Ok(key)
}

fn seal(key: &[u8], aad: &str, data: &[u8]) -> Result<Vec<u8>> {
    let nonce = random(12)?;
    let mut out = Vec::with_capacity(data.len() + OVERHEAD);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(data);
    let mut out = Zeroizing::new(out);
    let tag = Aes256Gcm::new_from_slice(key)
        .map_err(|_| Error::Unavailable)?
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), aad.as_bytes(), &mut out[12..])
        .map_err(|_| Error::Unavailable)?;
    out.extend_from_slice(&tag);
    Ok(std::mem::take(&mut *out))
}

fn unseal(key: &[u8], aad: &str, data: &[u8]) -> Result<Bytes> {
    if data.len() < OVERHEAD {
        return Err(Error::Denied);
    }
    let (nonce, body) = data.split_at(12);
    let mut buf = Zeroizing::new(body.to_vec());
    Aes256Gcm::new_from_slice(key)
        .map_err(|_| Error::Denied)?
        .decrypt_in_place(Nonce::from_slice(nonce), aad.as_bytes(), &mut *buf)
        .map_err(|_| Error::Denied)?;
    Ok(buf)
}

fn wrap(scope: &str, pass: Secret, root: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let salt = random(16)?;
    let wrapped = seal(
        &derive(pass, &salt)?,
        &format!("{FORMAT}|{scope}|root"),
        root,
    )?;
    Ok((salt.to_vec(), wrapped))
}

fn validate(scope: &str) -> Result<()> {
    if scope.split('/').count() != 3 || !scope.split('/').all(identifier) {
        return Err(Error::InvalidRequest);
    }
    Ok(())
}

struct Store {
    path: PathBuf,
    #[cfg(unix)]
    identity: (u64, u64),
}

#[cfg(unix)]
fn inspect(path: &Path, creating: bool) -> Result<Option<(u64, u64)>> {
    use std::{fs::symlink_metadata, os::unix::fs::MetadataExt, path::Component};
    let uid = rustix::process::geteuid().as_raw();
    let parent = path.parent().ok_or(Error::Denied)?;
    if path.components().any(|part| part == Component::ParentDir) {
        return Err(Error::Denied);
    }
    for dir in parent.ancestors() {
        let meta = symlink_metadata(dir).map_err(|_| Error::Unavailable)?;
        if !meta.is_dir() || (dir == parent && (meta.uid() != uid || meta.mode() & 0o077 != 0)) {
            return Err(Error::Denied);
        }
    }
    let mut identity = None;
    for suffix in ["", "-journal", "-wal", "-shm"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        let meta = match symlink_metadata(name) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(Error::Unavailable),
        };
        if !meta.is_file() || meta.uid() != uid || meta.mode() & 0o077 != 0 || meta.nlink() != 1 {
            return Err(Error::Denied);
        }
        if creating {
            return Err(Error::Conflict);
        }
        if suffix.is_empty() {
            identity = Some((meta.dev(), meta.ino()));
        }
    }
    Ok(identity)
}

impl Store {
    fn new(path: &Path) -> Result<Self> {
        #[cfg(unix)]
        let identity = inspect(path, false)?.ok_or(Error::Unavailable)?;
        Ok(Self {
            path: path.to_owned(),
            #[cfg(unix)]
            identity,
        })
    }

    fn check(&self) -> Result<()> {
        #[cfg(unix)]
        if inspect(&self.path, false)? != Some(self.identity) {
            return Err(Error::Denied);
        }
        Ok(())
    }
}

fn connect(path: &Path) -> Result<(Connection, Store)> {
    let store = Store::new(path)?;
    let conn = Connection::open_with_flags(
        &store.path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(db)?;
    store.check()?;
    conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;")
        .map_err(db)?;
    Ok((conn, store))
}

struct Header {
    salt: Vec<u8>,
    wrapped: Vec<u8>,
}

impl Header {
    fn check(&self, conn: &Connection) -> Result<()> {
        conn.query_row(
            "SELECT 1 FROM vault WHERE id=1 AND salt=?1 AND wrapped=?2",
            params![self.salt, self.wrapped],
            |_| Ok(()),
        )
        .optional()
        .map_err(db)?
        .ok_or(Error::Locked)
    }
}

pub struct Native {
    conn: Connection,
    store: Store,
    scope: String,
    root: Option<Bytes>,
    header: Header,
}

impl Native {
    pub fn create(path: &Path, namespace: &str, passphrase: Secret) -> Result<Self> {
        validate(namespace)?;
        let path = std::path::absolute(path).map_err(|_| Error::Unavailable)?;
        #[cfg(unix)]
        inspect(&path, true)?;
        let root = random(32)?;
        let (salt, wrapped) = wrap(namespace, passphrase, &root)?;
        // Derivation can be slow; check again before reserving the file.
        #[cfg(unix)]
        inspect(&path, true)?;
        let mut opts = OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::AlreadyExists => Error::Conflict,
                _ => Error::Unavailable,
            })?;
        let (mut conn, store) = connect(&path)?;
        let tx = conn.transaction().map_err(db)?;
        tx.execute_batch("CREATE TABLE vault(id INTEGER PRIMARY KEY CHECK(id=1), salt BLOB NOT NULL, wrapped BLOB NOT NULL) STRICT;
            CREATE TABLE versions(item TEXT NOT NULL, rev INTEGER NOT NULL CHECK(rev>0), wrapped BLOB NOT NULL, payload BLOB NOT NULL, PRIMARY KEY(item,rev)) STRICT;").map_err(db)?;
        tx.execute("INSERT INTO vault VALUES(1,?1,?2)", params![salt, wrapped])
            .map_err(db)?;
        tx.commit().map_err(|_| Error::OutcomeUnknown)?;
        Ok(Self {
            conn,
            store,
            scope: namespace.into(),
            root: Some(root),
            header: Header { salt, wrapped },
        })
    }

    pub fn open(path: &Path, namespace: &str, passphrase: Secret) -> Result<Self> {
        validate(namespace)?;
        let path = std::path::absolute(path).map_err(|_| Error::Unavailable)?;
        let (conn, store) = connect(&path)?;
        let (salt, wrapped): (Vec<u8>, Vec<u8>) = conn
            .query_row(HEADER, [], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(db)?;
        let root = unseal(
            &derive(passphrase, &salt)?,
            &format!("{FORMAT}|{namespace}|root"),
            &wrapped,
        )?;
        // A rewrap may have committed while deriving the unlock key.
        let header = Header { salt, wrapped };
        store.check()?;
        header.check(&conn)?;
        Ok(Self {
            conn,
            store,
            scope: namespace.into(),
            root: Some(root),
            header,
        })
    }

    pub fn rewrap(&mut self, passphrase: Secret) -> Result<()> {
        let root = self.root.as_ref().ok_or(Error::Locked)?;
        self.store.check()?;
        self.header.check(&self.conn)?;
        let (salt, wrapped) = wrap(&self.scope, passphrase, root)?;
        self.store.check()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db)?;
        if tx
            .execute(
                "UPDATE vault SET salt=?1,wrapped=?2 WHERE id=1 AND wrapped=?3 AND salt=?4",
                params![salt, wrapped, self.header.wrapped, self.header.salt],
            )
            .map_err(db)?
            != 1
        {
            return Err(Error::Locked);
        }
        tx.commit().map_err(|_| Error::OutcomeUnknown)?;
        self.header = Header { salt, wrapped };
        Ok(())
    }

    /// Offline maintenance: replace the vault and all version keys together.
    /// Retains revision numbers, history and tombstones. Requires a trusted
    /// complete source and external coordination of replicas and backups.
    pub fn rotate_keys(&mut self, passphrase: Secret) -> Result<u64> {
        self.store.check()?;
        let old = self.root.as_ref().ok_or(Error::Locked)?;
        self.header.check(&self.conn)?;
        let next = random(32)?;
        let (salt, wrapped) = wrap(&self.scope, passphrase, &next)?;
        self.store.check()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db)?;
        self.header.check(&tx)?;
        let count = rotate_rows(&tx, &self.scope, old, &next)?;
        if tx
            .execute(
                "UPDATE vault SET salt=?1,wrapped=?2 WHERE id=1",
                params![salt, wrapped],
            )
            .map_err(db)?
            != 1
        {
            return Err(Error::Unavailable);
        }
        if tx.commit().is_err() {
            self.root = None;
            return Err(Error::OutcomeUnknown);
        }
        self.root = Some(next);
        self.header = Header { salt, wrapped };
        Ok(count)
    }

    /// Visit authenticated version metadata in one read snapshot, without exporting values.
    pub(crate) fn visit_versions(
        &self,
        mut visit: impl FnMut(&str, u64, bool) -> Result<()>,
    ) -> Result<()> {
        let root = self.root.as_ref().ok_or(Error::Locked)?;
        self.store.check()?;
        let tx = self.conn.unchecked_transaction().map_err(db)?;
        self.header.check(&tx)?;
        {
            let mut query = tx
                .prepare("SELECT item,rev,wrapped,payload FROM versions ORDER BY item COLLATE BINARY,rev")
                .map_err(db)?;
            let mut rows = query.query([]).map_err(db)?;
            while let Some(row) = rows.next().map_err(db)? {
                let name: &str = row
                    .get_ref(0)
                    .map_err(db)?
                    .as_str()
                    .map_err(|_| Error::Denied)?;
                let key = Reference::parse(name)?;
                let rev: u64 = row.get(1).map_err(db)?;
                let wrapped = row
                    .get_ref(2)
                    .map_err(db)?
                    .as_blob()
                    .map_err(|_| Error::Denied)?;
                let payload = row
                    .get_ref(3)
                    .map_err(db)?
                    .as_blob()
                    .map_err(|_| Error::Denied)?;
                if wrapped.len() != 32 + OVERHEAD
                    || !(OVERHEAD..=MAX_SECRET + OVERHEAD).contains(&payload.len())
                {
                    return Err(Error::Denied);
                }
                let aad = context(&self.scope, &key, rev);
                let dek = unseal(root, &format!("{aad}|key"), wrapped)?;
                let data = unseal(&dek, &format!("{aad}|value"), payload)?;
                visit(name, rev, data.is_empty())?;
            }
        }
        self.store.check()?;
        tx.commit().map_err(db)
    }

    fn check(&self, key: &Reference) -> Result<()> {
        self.root.as_ref().ok_or(Error::Locked)?;
        if key
            .as_str()
            .strip_prefix("vault://")
            .and_then(|s| s.split('/').next())
            != self.scope.rsplit('/').next()
        {
            return Err(Error::Denied);
        }
        self.store.check()
    }

    fn read(&self, key: &Reference) -> Result<(u64, Bytes)> {
        self.check(key)?;
        let tx = self.conn.unchecked_transaction().map_err(db)?;
        self.header.check(&tx)?;
        let result = latest(
            &tx,
            &self.scope,
            self.root.as_ref().ok_or(Error::Locked)?,
            key,
        )?
        .filter(|(_, data)| !data.is_empty())
        .ok_or(Error::Unavailable)?;
        tx.commit().map_err(db)?;
        Ok(result)
    }

    fn append(&mut self, key: &Reference, expected: Option<u64>, data: &[u8]) -> Result<u64> {
        self.check(key)?;
        let root = self.root.as_ref().ok_or(Error::Locked)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db)?;
        self.header.check(&tx)?;
        let current = match latest(&tx, &self.scope, root, key)? {
            Some((_, data)) if data.is_empty() => return Err(Error::Conflict),
            row => row.map(|(rev, _)| rev),
        };
        if current != expected {
            return Err(Error::Conflict);
        }
        let rev = current.unwrap_or(0) + 1;
        if rev > i64::MAX as u64 {
            return Err(Error::Conflict);
        }
        let aad = context(&self.scope, key, rev);
        let dek = random(32)?;
        let wrapped = seal(root, &format!("{aad}|key"), &dek)?;
        let payload = seal(&dek, &format!("{aad}|value"), data)?;
        tx.execute(
            "INSERT INTO versions VALUES(?1,?2,?3,?4)",
            params![key.as_str(), rev, wrapped, payload],
        )
        .map_err(db)?;
        tx.commit().map_err(|_| Error::OutcomeUnknown)?;
        Ok(rev)
    }
}

fn rotate_rows(tx: &Connection, scope: &str, old: &[u8], next: &[u8]) -> Result<u64> {
    // Keyset pagination avoids retaining a vault's contents in memory or
    // mutating a table while a SELECT cursor is still stepping through it.
    let mut read=tx.prepare("SELECT item,rev,wrapped,payload FROM versions WHERE (item,rev)>(?1,?2) ORDER BY item,rev LIMIT 1").map_err(db)?;
    let mut write = tx
        .prepare("UPDATE versions SET wrapped=?1,payload=?2 WHERE item=?3 AND rev=?4")
        .map_err(db)?;
    let expected: u64 = tx
        .query_row("SELECT count(*) FROM versions", [], |r| r.get(0))
        .map_err(db)?;
    let (mut item, mut revision, mut retired, mut count) = (String::new(), 0u64, false, 0u64);
    while let Some((name, rev, wrapped, payload)) = read
        .query_row(params![item, revision], |row| {
            let name = row.get_ref(0)?.as_str()?;
            let wrapped = row.get_ref(2)?.as_blob()?;
            let payload = row.get_ref(3)?.as_blob()?;
            if name.len() > MAX_SECRET
                || wrapped.len() != 32 + OVERHEAD
                || !(OVERHEAD..=MAX_SECRET + OVERHEAD).contains(&payload.len())
            {
                return Err(rusqlite::Error::InvalidQuery);
            }
            Ok((
                name.to_owned(),
                row.get::<_, u64>(1)?,
                wrapped.to_vec(),
                payload.to_vec(),
            ))
        })
        .optional()
        .map_err(db)?
    {
        let key = Reference::parse(&name)?;
        if name
            .strip_prefix("vault://")
            .and_then(|s| s.split('/').next())
            != scope.rsplit('/').next()
            || (name == item && (retired || rev != revision + 1))
            || (name != item && rev != 1)
        {
            return Err(Error::Denied);
        }
        let aad = context(scope, &key, rev);
        let key_context = format!("{aad}|key");
        let value_context = format!("{aad}|value");
        let previous = unseal(old, &key_context, &wrapped)?;
        let data = unseal(&previous, &value_context, &payload)?;
        let fresh = random(32)?;
        let replacement = seal(next, &key_context, &fresh)?;
        let encrypted = seal(&fresh, &value_context, &data)?;
        if write
            .execute(params![replacement, encrypted, name, rev])
            .map_err(db)?
            != 1
        {
            return Err(Error::Unavailable);
        }
        retired = data.is_empty();
        item = name;
        revision = rev;
        count += 1;
    }
    if count != expected {
        return Err(Error::Denied);
    }
    Ok(count)
}

fn context(scope: &str, key: &Reference, rev: u64) -> String {
    format!("{FORMAT}|{scope}|secret|{}|{rev}", key.as_str())
}

fn latest(
    conn: &Connection,
    scope: &str,
    root: &[u8],
    key: &Reference,
) -> Result<Option<(u64, Bytes)>> {
    let row = conn
        .query_row(
            "SELECT rev,wrapped,payload FROM versions WHERE item=?1 ORDER BY rev DESC LIMIT 1",
            [key.as_str()],
            |r| {
                let rev: u64 = r.get(0)?;
                let wrapped = r.get_ref(1)?.as_blob()?;
                let payload = r.get_ref(2)?.as_blob()?;
                if rev == 0
                    || wrapped.len() != 32 + OVERHEAD
                    || !(OVERHEAD..=MAX_SECRET + OVERHEAD).contains(&payload.len())
                {
                    return Err(rusqlite::Error::InvalidQuery);
                }
                Ok((rev, wrapped.to_vec(), payload.to_vec()))
            },
        )
        .optional()
        .map_err(db)?;
    let Some((rev, wrapped, payload)) = row else {
        return Ok(None);
    };
    let aad = context(scope, key, rev);
    let dek = unseal(root, &format!("{aad}|key"), &wrapped)?;
    let data = unseal(&dek, &format!("{aad}|value"), &payload)?;
    // Secret rejects empty input, so only an authenticated delete yields zero bytes.
    Ok(Some((rev, data)))
}

impl Provider for Native {
    fn namespace(&self) -> &str {
        &self.scope
    }
    fn revision(&self, key: &Reference) -> Result<u64> {
        Ok(self.read(key)?.0)
    }
    fn put(&mut self, key: &Reference, expected: Option<u64>, value: Secret) -> Result<u64> {
        self.append(key, expected, value.expose())
    }
    fn get(&self, key: &Reference, revision: u64) -> Result<Secret> {
        let (rev, mut value) = self.read(key)?;
        if rev != revision {
            return Err(Error::Unavailable);
        }
        Secret::new(std::mem::take(&mut *value))
    }
    fn delete(&mut self, key: &Reference, revision: u64) -> Result<()> {
        self.append(key, Some(revision), &[]).map(drop)
    }
    fn lock(&mut self) {
        self.root = None;
    }
}
