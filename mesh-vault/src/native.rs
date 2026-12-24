//! Synthetic-only local provider. See NATIVE.md for trust assumptions.
use crate::contract::{identifier, Error, Provider, Reference, Secret, MAX_SECRET};
use aes_gcm::{aead::AeadInPlace, Aes256Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::{rngs::OsRng, RngCore};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use std::{fs::OpenOptions, path::Path};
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

fn connect(path: &Path) -> Result<Connection> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(db)?;
    conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;")
        .map_err(db)?;
    Ok(conn)
}

pub struct Native {
    conn: Connection,
    scope: String,
    root: Option<Bytes>,
    wrapped: Vec<u8>,
}

impl Native {
    pub fn create(path: &Path, namespace: &str, passphrase: Secret) -> Result<Self> {
        validate(namespace)?;
        let root = random(32)?;
        let (salt, wrapped) = wrap(namespace, passphrase, &root)?;
        let mut opts = OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::AlreadyExists => Error::Conflict,
                _ => Error::Unavailable,
            })?;
        let mut conn = connect(path)?;
        let tx = conn.transaction().map_err(db)?;
        tx.execute_batch("CREATE TABLE vault(id INTEGER PRIMARY KEY CHECK(id=1), salt BLOB NOT NULL, wrapped BLOB NOT NULL) STRICT;
            CREATE TABLE versions(item TEXT NOT NULL, rev INTEGER NOT NULL CHECK(rev>0), wrapped BLOB NOT NULL, payload BLOB NOT NULL, PRIMARY KEY(item,rev)) STRICT;").map_err(db)?;
        tx.execute("INSERT INTO vault VALUES(1,?1,?2)", params![salt, wrapped])
            .map_err(db)?;
        tx.commit().map_err(|_| Error::OutcomeUnknown)?;
        Ok(Self {
            conn,
            scope: namespace.into(),
            root: Some(root),
            wrapped,
        })
    }

    pub fn open(path: &Path, namespace: &str, passphrase: Secret) -> Result<Self> {
        validate(namespace)?;
        let conn = connect(path)?;
        let (salt, wrapped): (Vec<u8>, Vec<u8>) = conn
            .query_row(HEADER, [], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(db)?;
        let root = unseal(
            &derive(passphrase, &salt)?,
            &format!("{FORMAT}|{namespace}|root"),
            &wrapped,
        )?;
        Ok(Self {
            conn,
            scope: namespace.into(),
            root: Some(root),
            wrapped,
        })
    }

    pub fn rewrap(&mut self, passphrase: Secret) -> Result<()> {
        let (salt, wrapped) = wrap(
            &self.scope,
            passphrase,
            self.root.as_ref().ok_or(Error::Locked)?,
        )?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db)?;
        if tx
            .execute(
                "UPDATE vault SET salt=?1,wrapped=?2 WHERE id=1 AND wrapped=?3",
                params![salt, wrapped, self.wrapped],
            )
            .map_err(db)?
            != 1
        {
            return Err(Error::Conflict);
        }
        tx.commit().map_err(|_| Error::OutcomeUnknown)?;
        self.wrapped = wrapped;
        Ok(())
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
        Ok(())
    }

    fn read(&self, key: &Reference) -> Result<(u64, Bytes)> {
        self.check(key)?;
        latest(
            &self.conn,
            &self.scope,
            self.root.as_ref().ok_or(Error::Locked)?,
            key,
        )?
        .filter(|(_, data)| !data.is_empty())
        .ok_or(Error::Unavailable)
    }

    fn append(&mut self, key: &Reference, expected: Option<u64>, data: &[u8]) -> Result<u64> {
        self.check(key)?;
        let root = self.root.as_ref().ok_or(Error::Locked)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db)?;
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
