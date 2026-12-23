//! Development bridge for the SDK-staged AppImage initramfs only.
use ozmad::ozmafs::LocalItemStore;
use ozmad::qemu_guest_manager::QemuGuestConfig;
use ozmad::qemu_workload_backend::{reconcile_installation, QemuVmArtifact};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

#[cfg(feature = "sqlite-provider")]
#[path = "appimage/native.rs"]
mod appimage_native;

// The catalog trusts its host account. Record termination and reservation
// release, never the application's exit status or health.
fn record_stop(
    root: &Path,
    key: &str,
    revision: u64,
    token: &str,
    settings: Option<&[u8]>,
    documents: Option<&[u8]>,
) -> std::io::Result<()> {
    let tmp = root.join(format!(".{token}.pending"));
    let mut file = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    writeln!(file, "ozma-appimage-stopped-v1 {key} {revision} {token}")?;
    if let Some(value) = settings {
        file.write_all(b"settings:")?;
        file.write_all(value)?;
        file.write_all(b"\n")?;
        if let Some(snapshot) = documents {
            writeln!(file, "documents:{}", snapshot.len())?;
            file.write_all(snapshot)?;
        }
    }
    file.sync_all()?;
    fs::rename(tmp, root.join(format!("{token}.stopped")))?;
    File::open(root)?.sync_all()
}

const MAX_SNAPSHOT: usize = 517 * 1024;

fn valid_snapshot(snapshot: &[u8]) -> bool {
    if snapshot.len() > MAX_SNAPSHOT || (!snapshot.is_empty() && !snapshot.ends_with(b"\n")) {
        return false;
    }
    let Ok(text) = std::str::from_utf8(snapshot) else {
        return false;
    };
    let mut names = std::collections::BTreeSet::new();
    let mut total = 0;
    for line in text.split_terminator('\n') {
        let Some((name, data)) = line.split_once(':') else {
            return false;
        };
        let data = if let Some((payload, attrs)) = data.split_once(':') {
            let Some((mode, time)) = attrs.split_once(':') else {
                return false;
            };
            if mode.len() != 3
                || !matches!(mode.as_bytes(), [b'0'..=b'7', b'0', b'0'])
                || time.len() > 19
                || !time.bytes().all(|b| b.is_ascii_digit())
                || time.parse::<i64>().is_err()
            {
                return false;
            }
            payload
        } else {
            data
        };
        total += data.len();
        let path = name.strip_suffix('/').unwrap_or(name);
        if name.len() > 120
            || (name.ends_with('/') && !data.is_empty())
            || path.split('/').count() > 8
            || path.split('/').any(|part| {
                !(1..=64).contains(&part.len())
                    || !part.as_bytes()[0].is_ascii_alphanumeric()
                    || !part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            })
            || !names.insert(name)
            || names.len() > 32
            || total > 524288
            || data.len() % 2 != 0
            || !data
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return false;
        }
    }
    names.iter().all(|name| {
        let path = name.strip_suffix('/').unwrap_or(name);
        !(name.ends_with('/') && names.contains(path))
            && path.rfind('/').is_none_or(|i| names.contains(&path[..=i]))
    })
}

fn documents(serial: &[u8]) -> Option<Vec<u8>> {
    let mut snapshot = Vec::new();
    let mut ended = false;
    for raw in serial.split(|&b| b == b'\n') {
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if let Some(row) = line.strip_prefix(b"ozma-doc:") {
            if ended {
                return None;
            }
            snapshot.extend_from_slice(row);
            snapshot.push(b'\n');
        } else if line == b"ozma-doc-end" {
            if ended {
                return None;
            }
            ended = true;
        }
    }
    (ended && valid_snapshot(&snapshot)).then_some(snapshot)
}

fn store_error(e: ozmad::ozmafs::StoreError) -> std::io::Error {
    std::io::Error::other(format!("OzmaFS: {e:?}"))
}

// Guest output is untrusted data. Only the host supplies the receipt binding.
fn settings(serial: &[u8]) -> Option<&[u8]> {
    let mut lines = serial
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .filter(|line| line.starts_with(b"ozma-guest:") || line.starts_with(b"ozma-state:"));
    let (Some(b"ozma-guest: starting"), Some(payload), Some(b"ozma-guest: exit=0"), None) =
        (lines.next(), lines.next(), lines.next(), lines.next())
    else {
        return None;
    };
    let bytes = payload.strip_prefix(b"ozma-state:")?;
    if bytes.len() % 2 != 0
        || bytes.len() > 8192
        || !bytes
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return None;
    }
    Some(bytes)
}

// Raw snapshots remain readable. A leading NUL cannot start a valid filename.
const DELTA: &[u8; 8] = b"\0OZDOC01";
const INTERVAL: u64 = 16;
const HEADER: usize = 48;

fn encode_change(base: &[u8], next: &[u8]) -> Vec<u8> {
    let prefix = base.iter().zip(next).take_while(|(a, b)| a == b).count();
    let suffix = base[prefix..]
        .iter()
        .rev()
        .zip(next[prefix..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    if prefix + suffix <= HEADER {
        return next.to_vec();
    }
    let mut out = DELTA.to_vec();
    out.extend_from_slice(&(prefix as u32).to_le_bytes());
    out.extend_from_slice(&(suffix as u32).to_le_bytes());
    out.extend_from_slice(&Sha256::digest(next));
    out.extend_from_slice(&next[prefix..next.len() - suffix]);
    out
}

fn apply_change(base: &[u8], record: &[u8]) -> std::io::Result<Vec<u8>> {
    let invalid = || std::io::Error::other("invalid document delta");
    if record.len() < HEADER || !record.starts_with(DELTA) {
        return Err(invalid());
    }
    let prefix = u32::from_le_bytes(record[8..12].try_into().unwrap()) as usize;
    let suffix = u32::from_le_bytes(record[12..16].try_into().unwrap()) as usize;
    if prefix > base.len()
        || suffix > base.len() - prefix
        || record.len() - HEADER > MAX_SNAPSHOT - prefix - suffix
    {
        return Err(invalid());
    }
    let mut result = base[..prefix].to_vec();
    result.extend_from_slice(&record[HEADER..]);
    result.extend_from_slice(&base[base.len() - suffix..]);
    if Sha256::digest(&result)[..] != record[16..HEADER] || !valid_snapshot(&result) {
        return Err(invalid());
    }
    Ok(result)
}

use aws_lc_rs::aead::{self, LessSafeKey};

fn aad(owner: &str, revision: u64) -> Vec<u8> {
    format!("ozma-documents-v1:{owner}:{revision}").into_bytes()
}

fn protect(
    key: &LessSafeKey,
    owner: &str,
    revision: u64,
    mut record: Vec<u8>,
) -> std::io::Result<Vec<u8>> {
    let mut nonce = [0; 12];
    File::open("/dev/urandom")?.read_exact(&mut nonce)?;
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(nonce),
        aead::Aad::from(aad(owner, revision)),
        &mut record,
    )
    .map_err(|_| std::io::Error::other("document encryption failed"))?;
    record.extend_from_slice(&nonce);
    Ok(record)
}

fn snapshot_at(
    store: &LocalItemStore,
    owner: &str,
    revision: u64,
    key: Option<&LessSafeKey>,
) -> std::io::Result<Vec<u8>> {
    let mut record = store
        .get(owner, "documents", Some(revision))
        .map_err(store_error)?
        .bytes;
    if let Some(key) = key {
        let invalid = || std::io::Error::other("document authentication failed");
        if record.len() < 28 {
            return Err(invalid());
        }
        let nonce: [u8; 12] = record
            .split_off(record.len() - 12)
            .try_into()
            .map_err(|_| invalid())?;
        let size = key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(aad(owner, revision)),
                &mut record,
            )
            .map_err(|_| invalid())?
            .len();
        record.truncate(size);
    }
    if record.starts_with(DELTA) && revision > 1 && !(revision - 1).is_multiple_of(INTERVAL) {
        let base = snapshot_at(store, owner, revision - 1, key)?;
        apply_change(&base, &record)
    } else if valid_snapshot(&record) {
        Ok(record)
    } else {
        Err(std::io::Error::other("invalid document checkpoint"))
    }
}

// Keep restart scheduling decisions small and independent of catalog I/O so
// the host catalog can use this executable as the single policy authority.
fn restart_delay(base_seconds: u64, retry_index: u64) -> Option<u64> {
    if !(1..=3).contains(&retry_index) {
        return None;
    }
    base_seconds.checked_mul(1 << (retry_index - 1))
}

fn restart_status(
    attempts: u64,
    index: u64,
    code: i64,
    health_stop: bool,
    stop_requested: bool,
    oom: bool,
) -> Result<&'static str, &'static str> {
    if attempts > 3 || index > attempts {
        return Err("invalid restart attempt");
    }
    if stop_requested && !health_stop {
        return Ok("stopped");
    }
    if code == 0 && !health_stop {
        return Ok("success");
    }
    if code >= 124 || oom {
        return Ok("failed");
    }
    if index == attempts {
        return Ok(if index > 0 { "suspended" } else { "failed" });
    }
    Ok("retry-scheduled")
}

/// Atomically reserve the next managed service candidate, matching the catalog
/// scheduler's launching/pending accounting. Caller passes locally running jobs.
#[cfg(feature = "sqlite-provider")]
fn claim_service(
    root: &Path,
    boot: &str,
    busy: &[String],
) -> Result<Option<serde_json::Value>, Box<dyn std::error::Error>> {
    use rusqlite::{Connection, OpenFlags, TransactionBehavior};
    let mut db = Connection::open_with_flags(
        root.join("catalog.sqlite"),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(std::time::Duration::from_secs(3))?;
    db.execute_batch("PRAGMA synchronous=FULL;")?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (slots,): (i64,) = tx.query_row(
        "SELECT slots FROM guest_budget WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?,)),
    )?;
    let used: i64 = tx.query_row("SELECT count(*) FROM running", [], |r| r.get(0))?;
    let mut pending_stmt = tx.prepare("SELECT m.id,coalesce(r.memory_mib,512),coalesce(r.vcpus,1) FROM managed_apps m LEFT JOIN resource_profiles r USING(id) WHERE m.boot=?1 AND m.state='launching' AND m.id NOT IN (SELECT id FROM running)")?;
    let pending = pending_stmt
        .query_map([boot], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(pending_stmt);
    if slots - used <= pending.len() as i64 {
        tx.commit()?;
        return Ok(None);
    }
    let (mut ram, mut cpu): (i64, i64) = tx.query_row(
        "SELECT 512*slots,1000*slots FROM guest_budget WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let mut stmt = tx.prepare(
        "SELECT r.memory_mib,r.vcpus FROM running x LEFT JOIN resource_profiles r USING(id)",
    )?;
    for row in stmt.query_map([], |r| {
        Ok((
            r.get::<_, Option<i64>>(0)?.unwrap_or(512),
            r.get::<_, Option<i64>>(1)?.unwrap_or(1),
        ))
    })? {
        let (m, c) = row?;
        ram -= m;
        cpu -= c * 1000;
    }
    drop(stmt);
    for (_, m, c) in pending {
        ram -= m;
        cpu -= c * 1000;
    }
    let mut candidates = tx.prepare("SELECT m.id,m.revision,m.boot,m.state,m.live,coalesce(r.memory_mib,512),coalesce(r.vcpus,1)
        FROM managed_apps m JOIN installs i ON i.id=m.id AND i.revision=m.revision
        LEFT JOIN resource_profiles r ON r.id=m.id WHERE (m.boot IS NULL OR m.boot<>?1)
        AND m.id NOT IN (SELECT id FROM running) ORDER BY m.id")?;
    let rows = candidates
        .query_map([boot], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(candidates);
    for (id, revision, previous, state, live, memory, vcpus) in rows {
        if busy.contains(&id) || memory > ram || vcpus * 1000 > cpu {
            continue;
        }
        tx.execute(
            "UPDATE managed_apps SET boot=?1,state='launching' WHERE id=?2 AND revision=?3",
            (&boot, &id, revision),
        )?;
        tx.commit()?;
        return Ok(Some(
            serde_json::json!({"id":id,"revision":revision,"live":live,"state":state,"boot":previous}),
        ));
    }
    tx.commit()?;
    Ok(None)
}

/// Create a new catalog installation. The transaction is intentionally limited
/// to the fresh-install path: updates and retained-install approvals stay in Python.
#[cfg(feature = "sqlite-provider")]
fn select_fresh(
    root: &Path,
    generation: &str,
    digest: &str,
    details: Option<&str>,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    use rusqlite::{Connection, OpenFlags, TransactionBehavior};
    if generation.len() != 64
        || !generation
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("invalid generation or digest".into());
    }
    let mut db = Connection::open_with_flags(
        root.join("catalog.sqlite"),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(std::time::Duration::from_secs(3))?;
    db.execute_batch("PRAGMA synchronous=FULL; PRAGMA secure_delete=ON;")?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // Match catalog() initialization's tables/constraints; don't silently create
    // a partial schema in a database that has not been initialized by the host.
    let exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='installs')",
        [],
        |r| r.get(0),
    )?;
    if !exists {
        return Err("catalog schema is not initialized".into());
    }
    // Recheck under the write lock: garbage collection could have run after staging.
    let mut staged = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(root.join(format!("{generation}.pack")))?;
    let file = staged.metadata()?;
    if !file.is_file() || file.mode() & 0o222 != 0 || file.uid() != unsafe { libc::geteuid() } {
        return Err("missing immutable staged pack".into());
    }
    let expected: String = tx.query_row(
        "SELECT digest FROM managed_packs WHERE generation=?1 AND device=?2 AND inode=?3",
        (generation, file.dev(), file.ino()),
        |row| row.get(0),
    )?;
    let mut hash = Sha256::new();
    std::io::copy(&mut staged, &mut hash)?;
    if format!("{:x}", hash.finalize()) != expected {
        return Err("staged pack changed".into());
    }
    if let Some(details) = details {
        let value: serde_json::Value = serde_json::from_str(details)?;
        validate_details(&value)?;
    }
    let mut bytes = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    let id = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    if let Some(details) = details {
        tx.execute(
            "INSERT INTO display_metadata(id,generation,details) VALUES(?1,?2,?3)",
            (&id, generation, details),
        )?;
    }
    tx.execute("INSERT INTO installs(id,revision,generation,digest,previous_generation,previous_digest) VALUES(?1,1,?2,?3,NULL,NULL)", (&id,generation,digest))?;
    tx.commit()?;
    Ok(
        serde_json::json!({"id":id,"revision":1,"generation":generation,"digest":digest,"previous_generation":null,"previous_digest":null}),
    )
}

#[cfg(feature = "sqlite-provider")]
fn validate_details(v: &serde_json::Value) -> Result<(), Box<dyn std::error::Error>> {
    let obj = v.as_object().ok_or("metadata must be an object")?;
    if obj
        .keys()
        .any(|k| !["name", "version", "publisher", "icon", "verification"].contains(&k.as_str()))
    {
        return Err("invalid metadata fields".into());
    }
    for k in ["name", "version", "publisher", "icon", "verification"] {
        let s = obj
            .get(k)
            .and_then(|x| x.as_str())
            .ok_or("invalid metadata field")?;
        if s.chars().count() > if k == "icon" { 400_000 } else { 160 } {
            return Err("metadata field too long".into());
        }
    }
    if v["verification"] != "Unverified operator-supplied metadata" {
        return Err("invalid metadata verification".into());
    }
    Ok(())
}

/// Native lifecycle commit. The Python front-end performs package parsing and
/// policy checks while holding its catalog lock; this command repeats identity,
/// revision, staged-file and current-row checks in one SQLite write transaction.
#[cfg(feature = "sqlite-provider")]
fn lifecycle(
    root: &Path,
    operation: &str,
    id: &str,
    revision: u64,
    generation: &str,
    digest: &str,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior};
    if !matches!(
        operation,
        "update" | "rollback" | "reinstall" | "uninstall-retain"
    ) || id.len() != 32
        || !id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || revision == 0
        || generation.len() != 64
        || !generation
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("invalid lifecycle request".into());
    }
    let mut db = Connection::open_with_flags(
        root.join("catalog.sqlite"),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(std::time::Duration::from_secs(3))?;
    db.execute_batch("PRAGMA synchronous=FULL; PRAGMA secure_delete=ON;")?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if operation == "uninstall-retain" {
        if tx.query_row("SELECT EXISTS(SELECT 1 FROM pending_settings UNION ALL SELECT 1 FROM pending_save UNION ALL SELECT 1 FROM pending_restore)", [], |row| row.get::<_, bool>(0))? {
            return Err("guest recovery pending".into());
        }
        let saved: (i64, String, String) = tx.query_row(
            "SELECT revision,generation,digest FROM installs WHERE id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        if saved.0 as u64 != revision || saved.1 != generation || saved.2 != digest {
            return Err("missing installation or stale revision".into());
        }
        if tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM running WHERE id=?1)",
            [id],
            |r| r.get::<_, bool>(0),
        )? {
            return Err("installation in use".into());
        }
        tx.execute("DELETE FROM managed_apps WHERE id=?1", [id])?;
        let mut stmt = tx.prepare("SELECT grant_id,owner,recipient,file_version FROM grants WHERE owner=?1 OR recipient=?1")?;
        let grants = stmt
            .query_map([id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        for (grant_id, owner, recipient, version) in grants {
            tx.execute("INSERT INTO share_events(timestamp,action,grant_id,owner,recipient,file_version) VALUES(unixepoch(),'invalidate',?1,?2,?3,?4)", (&grant_id,&owner,&recipient,version))?;
        }
        tx.execute("DELETE FROM share_events WHERE seq <= (SELECT coalesce(max(seq),0)-512 FROM share_events)", [])?;
        tx.execute("DELETE FROM grants WHERE owner=?1 OR recipient=?1", [id])?;
        tx.execute(
            "INSERT INTO retained_installs VALUES (?1,?2,?3,?4)",
            (id, revision + 1, saved.1, saved.2),
        )?;
        tx.execute("DELETE FROM installs WHERE id=?1", [id])?;
        tx.commit()?;
        return Ok(serde_json::json!({"id":id,"revision":revision+1,"retained":true}));
    }
    if operation == "reinstall" {
        let saved: (i64, String, String) = tx.query_row(
            "SELECT revision,generation,digest FROM retained_installs WHERE id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        if saved.0 as u64 != revision || saved.1 != generation || saved.2 != digest {
            return Err("reinstall approval mismatch".into());
        }
        let mut file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(root.join(format!("{generation}.pack")))?;
        let st = file.metadata()?;
        if !st.is_file() || st.mode() & 0o222 != 0 || st.uid() != unsafe { libc::geteuid() } {
            return Err("unsafe staged pack".into());
        }
        let expected: String = tx.query_row(
            "SELECT digest FROM managed_packs WHERE generation=?1 AND device=?2 AND inode=?3",
            (generation, st.dev(), st.ino()),
            |r| r.get(0),
        )?;
        let mut hash = Sha256::new();
        std::io::copy(&mut file, &mut hash)?;
        if format!("{:x}", hash.finalize()) != expected {
            return Err("staged pack changed".into());
        }
        if tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM running WHERE id=?1)",
            [id],
            |r| r.get::<_, bool>(0),
        )? {
            return Err("installation in use".into());
        }
        tx.execute(
            "INSERT INTO installs VALUES (?1,?2,?3,?4,NULL,NULL)",
            (id, revision + 1, generation, digest),
        )?;
        tx.execute("DELETE FROM retained_installs WHERE id=?1", [id])?;
        tx.commit()?;
        return Ok(
            serde_json::json!({"id":id,"revision":revision+1,"generation":generation,"digest":digest,
            "previous_generation":null,"previous_digest":null}),
        );
    }
    type InstallationRow = (i64, String, String, Option<String>, Option<String>);
    let row: Option<InstallationRow> = tx.query_row(
        "SELECT revision,generation,digest,previous_generation,previous_digest FROM installs WHERE id=?1", [id],
        |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
    let (rev, current, current_digest, previous, previous_digest) =
        row.ok_or("missing installation")?;
    if rev as u64 != revision {
        return Err("missing installation or stale revision".into());
    }
    if tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM running WHERE id=?1)",
        [id],
        |r| r.get::<_, bool>(0),
    )? {
        return Err("installation in use".into());
    }
    let (target, target_digest) = if operation == "rollback" {
        (
            previous.ok_or("rollback approval mismatch")?,
            previous_digest.ok_or("rollback approval mismatch")?,
        )
    } else {
        (generation.to_owned(), digest.to_owned())
    };
    if target != generation
        || target_digest != digest
        || (operation == "update" && target == current)
    {
        return Err("lifecycle approval mismatch".into());
    }
    // Revalidate the managed package even when selecting an approved predecessor.
    {
        let mut file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(root.join(format!("{generation}.pack")))?;
        let st = file.metadata()?;
        if !st.is_file() || st.mode() & 0o222 != 0 || st.uid() != unsafe { libc::geteuid() } {
            return Err("unsafe staged pack".into());
        }
        let expected: String = tx.query_row(
            "SELECT digest FROM managed_packs WHERE generation=?1 AND device=?2 AND inode=?3",
            (generation, st.dev(), st.ino()),
            |r| r.get(0),
        )?;
        let mut hash = Sha256::new();
        std::io::copy(&mut file, &mut hash)?;
        if format!("{:x}", hash.finalize()) != expected {
            return Err("staged pack changed".into());
        }
    }
    tx.execute("DELETE FROM managed_apps WHERE id=?1", [id])?;
    // Retain catalog share history semantics, including one invalidation event
    // per grant before deleting the grants.
    let mut stmt = tx.prepare(
        "SELECT grant_id,owner,recipient,file_version FROM grants WHERE owner=?1 OR recipient=?1",
    )?;
    let grants = stmt
        .query_map([id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    for (grant_id, owner, recipient, version) in grants {
        tx.execute("INSERT INTO share_events(timestamp,action,grant_id,owner,recipient,file_version) VALUES(unixepoch(),'invalidate',?1,?2,?3,?4)",
            (&grant_id,&owner,&recipient,version))?;
    }
    tx.execute(
        "DELETE FROM share_events WHERE seq <= (SELECT coalesce(max(seq),0)-512 FROM share_events)",
        [],
    )?;
    tx.execute("DELETE FROM grants WHERE owner=?1 OR recipient=?1", [id])?;
    tx.execute("UPDATE installs SET revision=revision+1,previous_generation=generation,previous_digest=digest,generation=?1,digest=?2 WHERE id=?3", (generation,digest,id))?;
    tx.commit()?;
    Ok(
        serde_json::json!({"id":id,"revision":revision+1,"generation":generation,"digest":digest,
        "previous_generation":current,"previous_digest":current_digest}),
    )
}

#[cfg(feature = "sqlite-provider")]
fn scheduler_cli(args: &[std::ffi::OsString]) -> Result<bool, Box<dyn std::error::Error>> {
    if args.first().is_none_or(|a| a != "scheduler-claim") {
        return Ok(false);
    }
    let [_, root, boot, busy @ ..] = args else {
        return Err(
            "usage: scheduler-claim CATALOG_ROOT BOOT_ID [BUSY_INSTALLATION_ID ...]".into(),
        );
    };
    let root = Path::new(root);
    let meta = fs::symlink_metadata(root)?;
    if !meta.is_dir() || meta.mode() & 0o077 != 0 || meta.uid() != unsafe { libc::geteuid() } {
        return Err("unsafe catalog root".into());
    }
    let boot = boot.to_str().ok_or("invalid boot ID")?;
    let busy = busy
        .iter()
        .map(|s| s.to_str().map(str::to_owned).ok_or("invalid busy ID"))
        .collect::<Result<Vec<_>, _>>()?;
    serde_json::to_writer(std::io::stdout().lock(), &claim_service(root, boot, &busy)?)?;
    println!();
    Ok(true)
}

fn restart_cli(args: &[std::ffi::OsString]) -> Result<bool, Box<dyn std::error::Error>> {
    use std::io::Write;
    if args
        .first()
        .is_none_or(|arg| arg != "restart-delay" && arg != "restart-decision")
    {
        return Ok(false);
    }
    let number = |arg: &std::ffi::OsString| -> Result<u64, Box<dyn std::error::Error>> {
        Ok(arg.to_str().ok_or("invalid integer")?.parse()?)
    };
    match args {
        [op, base, index] if op == "restart-delay" => {
            let delay = restart_delay(number(base)?, number(index)?).ok_or("restart delay overflow")?;
            serde_json::to_writer(std::io::stdout().lock(), &serde_json::json!({"delay_seconds": delay}))?;
            std::io::stdout().write_all(b"\n")?;
        }
        [op, attempts, index, code, health, requested, oom] if op == "restart-decision" => {
            let attempts = number(attempts)?;
            let index = number(index)?;
            let code = code.to_str().ok_or("invalid exit code")?.parse::<i64>()?;
            let flag = |arg: &std::ffi::OsString| -> Result<bool, Box<dyn std::error::Error>> {
                match arg.to_str() { Some("true") => Ok(true), Some("false") => Ok(false), _ => Err("expected true or false".into()) }
            };
            let status = restart_status(attempts, index, code, flag(health)?, flag(requested)?, flag(oom)?)?;
            serde_json::to_writer(std::io::stdout().lock(), &serde_json::json!({"status": status}))?;
            std::io::stdout().write_all(b"\n")?;
        }
        _ => return Err("usage: restart-delay BASE_SECONDS RETRY_INDEX | restart-decision ATTEMPTS INDEX EXIT_CODE HEALTH_STOP STOP_REQUESTED OOM".into()),
    }
    Ok(true)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if let [command, current, target] = args.as_slice() {
        if command == "catalog-boot-outcome" {
            use ozmad::platform_update_authority::{BootMetadataSnapshot, RollbackFloorState};
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Evidence {
                appraised: BootMetadataSnapshot,
                old: RollbackFloorState,
                observed: BootMetadataSnapshot,
                protected: RollbackFloorState,
            }
            let e: Evidence = serde_json::from_reader(std::io::stdin().take(65536))?;
            if current.to_str() != Some(e.appraised.state.active.generation_id.as_str())
                || target.to_str()
                    != e.appraised
                        .state
                        .trial
                        .as_ref()
                        .map(|g| g.generation_id.as_str())
            {
                return Err("wrong catalog trial".into());
            }
            println!(
                "{}",
                ozmad::ozmapack_ab::catalog_outcome(
                    &e.appraised,
                    &e.old,
                    &e.observed,
                    &e.protected
                )?
            );
            return Ok(());
        }
    }
    #[cfg(feature = "sqlite-provider")]
    if scheduler_cli(&args)? {
        return Ok(());
    }
    #[cfg(feature = "sqlite-provider")]
    if args.first().is_some_and(|a| a == "catalog-idle") {
        let [_, root, id, revision, token] = args.as_slice() else {
            return Err("usage: catalog-idle ROOT INSTALLATION REVISION TOKEN".into());
        };
        let root = Path::new(root);
        let meta = fs::symlink_metadata(root)?;
        if !meta.is_dir() || meta.mode() & 0o077 != 0 || meta.uid() != unsafe { libc::geteuid() } {
            return Err("unsafe catalog root".into());
        }
        let id = id.to_str().ok_or("invalid installation")?;
        let revision = revision
            .to_str()
            .ok_or("invalid revision")?
            .parse::<u64>()?;
        let token = token.to_str().ok_or("invalid token")?;
        println!(
            "{}",
            appimage_native::validate_receipt(root, id, revision, token)?
        );
        return Ok(());
    }
    #[cfg(feature = "sqlite-provider")]
    if args.first().is_some_and(|a| a == "catalog-migrate") {
        let [_, root] = args.as_slice() else {
            return Err("usage: catalog-migrate ROOT".into());
        };
        let root = Path::new(root);
        let meta = fs::symlink_metadata(root)?;
        if !meta.is_dir() || meta.mode() & 0o077 != 0 || meta.uid() != unsafe { libc::geteuid() } {
            return Err("unsafe catalog root".into());
        }
        appimage_native::migrate(root)?;
        println!("{{\"migrated\":true}}");
        return Ok(());
    }
    #[cfg(feature = "sqlite-provider")]
    if args.first().is_some_and(|a| a == "select-fresh") {
        let [_, root, generation, digest, details @ ..] = args.as_slice() else {
            return Err("usage: select-fresh CATALOG_ROOT GENERATION DIGEST [DETAILS_JSON]".into());
        };
        let root = Path::new(root);
        let meta = fs::symlink_metadata(root)?;
        if !meta.is_dir() || meta.mode() & 0o077 != 0 || meta.uid() != unsafe { libc::geteuid() } {
            return Err("unsafe catalog root".into());
        }
        let generation = generation.to_str().ok_or("invalid generation")?;
        let digest = digest.to_str().ok_or("invalid digest")?;
        if details.len() > 1 {
            return Err("too many details arguments".into());
        }
        let input = if details.first().is_some_and(|s| s == "-") {
            let mut body = String::new();
            std::io::stdin()
                .take(512 * 1024)
                .read_to_string(&mut body)?;
            Some(body)
        } else {
            None
        };
        let details = input.as_deref().or(details
            .first()
            .map(|s| s.to_str().ok_or("invalid details"))
            .transpose()?);
        serde_json::to_writer(
            std::io::stdout().lock(),
            &select_fresh(root, generation, digest, details)?,
        )?;
        println!();
        return Ok(());
    }
    #[cfg(feature = "sqlite-provider")]
    if args.first().is_some_and(|a| a == "lifecycle") {
        let [_, root, operation, id, revision, generation, digest] = args.as_slice() else {
            return Err("usage: lifecycle ROOT OP ID REVISION GENERATION DIGEST".into());
        };
        let root = Path::new(root);
        let meta = fs::symlink_metadata(root)?;
        if !meta.is_dir() || meta.mode() & 0o077 != 0 || meta.uid() != unsafe { libc::geteuid() } {
            return Err("unsafe catalog root".into());
        }
        let operation = operation.to_str().ok_or("invalid lifecycle argument")?;
        let id = id.to_str().ok_or("invalid lifecycle argument")?;
        let revision = revision
            .to_str()
            .ok_or("invalid lifecycle argument")?
            .parse()?;
        let generation = generation.to_str().ok_or("invalid lifecycle argument")?;
        let digest = digest.to_str().ok_or("invalid lifecycle argument")?;
        let result = lifecycle(root, operation, id, revision, generation, digest)?;
        serde_json::to_writer(std::io::stdout().lock(), &result)?;
        println!();
        return Ok(());
    }
    if restart_cli(&args)? {
        return Ok(());
    }
    if let [op, root, key, version, token] = args.as_slice() {
        if op == "documents" || op == "sealed-documents" {
            let cipher = if op == "sealed-documents" {
                let mut secret = zeroize::Zeroizing::new([0u8; 32]);
                std::io::stdin().read_exact(&mut *secret)?;
                Some(LessSafeKey::new(
                    aead::UnboundKey::new(&aead::AES_256_GCM, &*secret)
                        .map_err(|_| "invalid document key")?,
                ))
            } else {
                None
            };
            let owner = key.to_str().ok_or("invalid owner")?;
            let revision = version.to_str().ok_or("invalid revision")?.parse::<u64>()?;
            let request = token.to_str().ok_or("invalid request")?;
            let valid = |s: &str| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit());
            if !valid(owner) || (!matches!(request, "read" | "history") && !valid(request)) {
                return Err("invalid identity".into());
            }
            let mut store =
                LocalItemStore::open(Path::new(root).join(format!("documents-{owner}")))
                    .map_err(store_error)?;
            if request == "history" {
                let mut page = store
                    .committed_feed(owner, revision, 64)
                    .map_err(store_error)?;
                // History identifies logical snapshots, independent of storage encoding.
                for entry in &mut page.entries {
                    let bytes = snapshot_at(&store, owner, entry.revision, cipher.as_ref())?;
                    entry.digest = format!("{:x}", Sha256::digest(&bytes));
                    entry.bytes = bytes.len() as u64;
                }
                serde_json::to_writer(std::io::stdout().lock(), &page)?;
            } else if request == "read" {
                std::io::stdout().write_all(&snapshot_at(
                    &store,
                    owner,
                    revision,
                    cipher.as_ref(),
                )?)?;
            } else {
                let mut snapshot = Vec::new();
                std::io::stdin()
                    .take(MAX_SNAPSHOT as u64 + 1)
                    .read_to_end(&mut snapshot)?;
                if !valid_snapshot(&snapshot) {
                    return Err("invalid document snapshot".into());
                }
                // Randomized encryption changes the store fingerprint. On replay,
                // verify the original receipt, predecessor and authenticated result.
                if cipher.is_some() {
                    if let Some(receipt) = store.lookup_receipt(owner, request) {
                        let committed = receipt.revision.ok_or("previous document write failed")?;
                        if revision.checked_add(1) != Some(committed)
                            || snapshot_at(&store, owner, committed, cipher.as_ref())? != snapshot
                        {
                            return Err("document request conflict".into());
                        }
                        println!("{committed}");
                        return Ok(());
                    }
                }
                // Use the expected predecessor even on replay or after restore.
                let record = if revision % INTERVAL == 0 {
                    snapshot
                } else {
                    encode_change(
                        &snapshot_at(&store, owner, revision, cipher.as_ref())?,
                        &snapshot,
                    )
                };
                let record = if let Some(key) = cipher.as_ref() {
                    protect(
                        key,
                        owner,
                        revision.checked_add(1).ok_or("revision overflow")?,
                        record,
                    )?
                } else {
                    record
                };
                let receipt = store
                    .put(owner, "documents", request, revision, &record)
                    .map_err(store_error)?;
                println!("{}", receipt.revision.ok_or("missing committed revision")?);
            }
            return Ok(());
        }
    }
    let mut memory_mib = 512;
    let mut vcpus = 1;
    let args = if args.first().is_some_and(|arg| arg == "--memory-mib") {
        if args.len() < 4 || args[2] != "--vcpus" {
            return Err("expected --memory-mib VALUE --vcpus VALUE before guest arguments".into());
        }
        memory_mib = args[1].to_str().ok_or("invalid memory")?.parse::<u32>()?;
        vcpus = args[3].to_str().ok_or("invalid vcpus")?.parse::<u8>()?;
        if !matches!(memory_mib, 512 | 768 | 1024) || !matches!(vcpus, 1 | 2) {
            return Err("unsupported guest profile".into());
        }
        &args[4..]
    } else {
        args.as_slice()
    };
    let [qemu, kernel, initramfs, state_root, rest @ ..] = args else {
        return Err(
            "expected QEMU KERNEL INITRAMFS PRIVATE_STATE [INSTALLATION CATALOG REVISION TOKEN]"
                .into(),
        );
    };
    let live = rest.len() == 5 && rest[4] == "live-mount";
    let catalog = match if live { &rest[..4] } else { rest } {
        [] => None,
        [key, root, revision, token] => {
            let key = key.to_str().ok_or("invalid installation ID")?;
            let token = token.to_str().ok_or("invalid run token")?;
            let revision = revision
                .to_str()
                .ok_or("invalid revision")?
                .parse::<u64>()?;
            let root = Path::new(root);
            let meta = fs::symlink_metadata(root)?;
            if !meta.is_dir()
                || meta.mode() & 0o077 != 0
                || meta.uid() != unsafe { libc::geteuid() }
                || revision == 0
                || token.len() != 32
                || !token.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err("invalid catalog receipt binding".into());
            }
            Some((key, root, revision, token))
        }
        _ => return Err("unexpected arguments".into()),
    };
    if catalog.is_none() && (memory_mib != 512 || vcpus != 1) {
        return Err("custom guest profile requires a catalog reservation".into());
    }
    let artifact = QemuVmArtifact::new(QemuGuestConfig {
        id: "appimage".into(),
        qemu: qemu.into(),
        kernel: kernel.into(),
        initramfs: initramfs.into(),
        state_root: state_root.into(),
        kernel_cmdline: "console=ttyS0 quiet panic=-1 rdinit=/init 8250.nr_uarts=8".into(),
        memory_mib,
        vcpus,
    })?;
    let serial = reconcile_installation(artifact, Default::default(), catalog.map(|c| c.0))?;
    if let Some((key, root, revision, token)) = catalog {
        let snapshot = if live { None } else { documents(&serial) };
        let frame = settings(&serial).filter(|_| snapshot.is_some());
        record_stop(root, key, revision, token, frame, snapshot.as_deref())?;
        if !live
            && frame.is_none()
            && serial
                .split(|&b| b == b'\n')
                .any(|line| line.starts_with(b"ozma-guest: exit=0"))
        {
            std::io::stdout().write_all(b"ozma-guest: invalid settings\n")?;
            return Ok(());
        }
    }
    // Keep private guest payloads out of the caller's diagnostic stream.
    let mut out = std::io::stdout().lock();
    for line in serial.split(|&b| b == b'\n') {
        if line.starts_with(b"ozma-guest:") {
            out.write_all(line)?;
            out.write_all(b"\n")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        apply_change, encode_change, restart_delay, restart_status, settings, valid_snapshot,
        HEADER,
    };

    #[cfg(feature = "sqlite-provider")]
    #[test]
    fn native_receipt_validation_is_exact_and_idle_is_read_only() {
        use rusqlite::Connection;
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(format!(
            "ozma-receipt-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let db = Connection::open(dir.join("catalog.sqlite")).unwrap();
        db.execute_batch("CREATE TABLE running(slot INTEGER,id TEXT,revision INTEGER,token TEXT);")
            .unwrap();
        let id = "a".repeat(32);
        let token = "b".repeat(32);
        db.execute("INSERT INTO running VALUES(1,?1,7,?2)", (&id, &token))
            .unwrap();
        drop(db);
        assert_eq!(
            super::appimage_native::validate_receipt(&dir, &id, 7, &token).unwrap(),
            "held"
        );
        assert!(super::appimage_native::validate_receipt(&dir, &id, 8, &token).is_err());
        assert_eq!(
            super::appimage_native::validate_receipt(&dir, &id, 7, &"c".repeat(32)).unwrap(),
            "idle"
        );
        let db = Connection::open(dir.join("catalog.sqlite")).unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM running", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(feature = "sqlite-provider")]
    #[test]
    fn fresh_selection_is_atomic_and_never_replaces_existing_rows() {
        use rusqlite::Connection;
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::DirBuilderExt;
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::fs::PermissionsExt;
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ozma-select-{}-{stamp}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let db = Connection::open(dir.join("catalog.sqlite")).unwrap();
        db.execute_batch("CREATE TABLE installs(id TEXT PRIMARY KEY,revision INTEGER NOT NULL,generation TEXT NOT NULL,digest TEXT NOT NULL,previous_generation TEXT,previous_digest TEXT);
            CREATE TABLE display_metadata(id TEXT,generation TEXT,details TEXT,PRIMARY KEY(id,generation));").unwrap();
        drop(db);
        let generation = "a".repeat(64);
        let digest = "b".repeat(64);
        let path = dir.join(format!("{generation}.pack"));
        assert!(super::select_fresh(&dir, &generation, &digest, None).is_err());
        std::fs::File::create(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let db = Connection::open(dir.join("catalog.sqlite")).unwrap();
        db.execute_batch("CREATE TABLE managed_packs(generation TEXT, device INTEGER, inode INTEGER, digest TEXT);").unwrap();
        let st = path.metadata().unwrap();
        db.execute(
            "INSERT INTO managed_packs VALUES (?,?,?,?)",
            (
                &generation,
                st.dev(),
                st.ino(),
                format!("{:x}", Sha256::digest([])),
            ),
        )
        .unwrap();
        drop(db);
        let details = r#"{"name":"Example","version":"1","publisher":"","icon":"","verification":"Unverified operator-supplied metadata"}"#;
        let first = super::select_fresh(&dir, &generation, &digest, Some(details)).unwrap();
        assert_eq!(first["revision"], 1);
        assert_eq!(first["id"].as_str().unwrap().len(), 32);
        assert!(super::select_fresh(&dir, &generation, &digest, Some("{}")).is_err());
        let db = Connection::open(dir.join("catalog.sqlite")).unwrap();
        let count: i64 = db
            .query_row("SELECT count(*) FROM installs", [], |r| r.get(0))
            .unwrap();
        let metadata: i64 = db
            .query_row("SELECT count(*) FROM display_metadata", [], |r| r.get(0))
            .unwrap();
        assert_eq!((count, metadata), (1, 1));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(feature = "sqlite-provider")]
    #[test]
    fn scheduler_claim_is_atomic_and_revision_boot_scoped() {
        use rusqlite::Connection;
        use std::os::unix::fs::DirBuilderExt;
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ozma-claim-{}-{stamp}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let db = Connection::open(dir.join("catalog.sqlite")).unwrap();
        db.execute_batch("CREATE TABLE guest_budget(singleton INTEGER PRIMARY KEY,epoch INTEGER,slots INTEGER,headroom_mib INTEGER);
            INSERT INTO guest_budget VALUES(1,0,2,0);
            CREATE TABLE running(slot INTEGER,id TEXT,revision INTEGER,token TEXT);
            CREATE TABLE installs(id TEXT,revision INTEGER);
            CREATE TABLE managed_apps(id TEXT,revision INTEGER,boot TEXT,state TEXT,live INTEGER);
            CREATE TABLE resource_profiles(id TEXT,epoch INTEGER,memory_mib INTEGER,vcpus INTEGER);
            INSERT INTO installs VALUES('a',1),('b',1),('0',2);
            INSERT INTO managed_apps VALUES('a',1,NULL,'stopped',0),('b',1,NULL,'stopped',0),('0',1,NULL,'queued',1);").unwrap();
        drop(db);
        let a = super::claim_service(&dir, "boot", &[]).unwrap().unwrap();
        assert_eq!(a["id"], "a");
        assert_eq!(
            super::claim_service(&dir, "boot", &[]).unwrap().unwrap()["id"],
            "b"
        );
        assert!(super::claim_service(&dir, "boot", &[]).unwrap().is_none());
        assert_eq!(
            super::claim_service(&dir, "boot2", &[]).unwrap().unwrap()["id"],
            "a"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn restart_policy_matches_catalog_schedule_and_decisions() {
        assert_eq!(restart_delay(3, 1), Some(3));
        assert_eq!(restart_delay(3, 2), Some(6));
        assert_eq!(restart_delay(3, 3), Some(12));
        assert_eq!(restart_delay(3, 0), None);
        assert_eq!(
            restart_status(2, 1, 1, false, false, false),
            Ok("retry-scheduled")
        );
        assert_eq!(
            restart_status(2, 2, 1, false, false, false),
            Ok("suspended")
        );
        assert_eq!(restart_status(2, 1, 0, false, false, false), Ok("success"));
        assert_eq!(restart_status(2, 1, 1, false, true, false), Ok("stopped"));
        assert_eq!(restart_status(2, 1, 1, false, false, true), Ok("failed"));
        assert_eq!(restart_status(0, 0, 1, false, false, false), Ok("failed"));
        assert!(restart_status(4, 0, 0, false, false, false).is_err());
    }

    #[test]
    fn bounded_delta_round_trip_and_damage() {
        let base = format!("a:{}\n", "ff".repeat(65536)).into_bytes();
        for replacement in ["00", "", "ff"] {
            let mut next = base.clone();
            next.splice(200..202, replacement.bytes());
            let mut record = encode_change(&base, &next);
            assert!(record.len() <= HEADER + 2);
            assert_eq!(apply_change(&base, &record).unwrap(), next);
            assert!(apply_change(&base, &record[..HEADER - 1]).is_err());
            record[16] ^= 1;
            assert!(apply_change(&base, &record).is_err());
            record[8..12].fill(255);
            assert!(apply_change(&base, &record).is_err());
        }
        assert_eq!(encode_change(&base, b"a:00\n"), b"a:00\n");
    }

    #[test]
    fn document_snapshot_limits() {
        assert!(valid_snapshot(b""));
        assert!(valid_snapshot(b"a.txt:00ff\nb:\n"));
        assert!(!valid_snapshot(b"a/:000:1\n"));
        assert!(valid_snapshot(b"a/::500:1\na/b:00:400:1234567890\n"));
        assert!(valid_snapshot(b"a/:\na/b/:\na/b/c:00ff\na/empty/:\n"));
        for bad in [
            "a:00:755:1\n",
            "a:00:600:9223372036854775808\n",
            "a/:00\n",
            "a:ff\na/:\n",
            "a/:\na/../x:ff\n",
            "a/:\na//:ff\n",
            "../x:00\n",
            "a/b:00\n",
            ".env:00\n",
            "a:00\na:01\n",
            "a:ff",
            "a:0\n",
            "a:zz\n",
        ] {
            assert!(!valid_snapshot(bad.as_bytes()));
        }
        let files = (0..33).map(|n| format!("file{n}:00\n")).collect::<String>();
        assert!(!valid_snapshot(files.as_bytes()));
        assert!(valid_snapshot(
            format!("a:{}\n", "ff".repeat(262144)).as_bytes()
        ));
        assert!(!valid_snapshot(
            format!("a:{}\nb:ff\n", "ff".repeat(262144)).as_bytes()
        ));
    }

    #[test]
    fn only_one_bounded_successful_frame_can_change_settings() {
        let frame = |value: &str, status| {
            format!("ozma-guest: starting\r\nozma-state:{value}\r\nozma-guest: exit={status}\r\n")
        };
        for value in ["", "00ff", &"ab".repeat(4096)] {
            assert_eq!(settings(frame(value, 0).as_bytes()), Some(value.as_bytes()));
        }
        for value in ["a", "gg", "00\nozma-state:ff", &"00".repeat(4097)] {
            assert_eq!(settings(frame(value, 0).as_bytes()), None);
        }
        assert_eq!(settings(frame("abcd", 23).as_bytes()), None);
    }
}
