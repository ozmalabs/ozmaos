//! Native helpers for catalog operations whose authority is local SQLite.
//! Hold accounting, receipt payload application, and data recovery deliberately
//! remain in appimage_catalog.py.

use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use std::path::Path;

fn token(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Validate the running identity and return idle only when the token
/// no longer owns a running row. Never changes holds or applies receipt data.
pub(super) fn validate_receipt(
    root: &Path,
    id: &str,
    revision: u64,
    request: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    if !token(id) || !token(request) || revision == 0 {
        return Err("invalid receipt binding".into());
    }
    let db = Connection::open_with_flags(
        root.join("catalog.sqlite"),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let mut stmt = db.prepare("SELECT id,revision,token FROM running WHERE token=?1")?;
    let row: Option<(String, i64, String)> = stmt
        .query_row([request], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?;
    match row {
        None => Ok("idle".into()),
        Some((held, rev, tok)) if held == id && rev == revision as i64 && tok == request => {
            Ok("held".into())
        }
        Some(_) => Err("receipt token binding mismatch".into()),
    }
}

/// Perform catalog initialization/migration atomically in SQLite. Payload and
/// hold tables are intentionally not interpreted or changed here.
pub(super) fn migrate(root: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut db = Connection::open_with_flags(
        root.join("catalog.sqlite"),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(std::time::Duration::from_secs(3))?;
    db.execute_batch("PRAGMA synchronous=FULL; PRAGMA secure_delete=ON;")?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let has = |table: &str| -> rusqlite::Result<bool> {
        tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
            [table],
            |r| r.get(0),
        )
    };
    if !has("installs")? {
        return Err("catalog schema is not initialized".into());
    }
    // Columns added by catalog() over time; use PRAGMA introspection under the lock.
    for (table, name, declaration) in [
        ("guest_budget", "headroom_mib", "INTEGER NOT NULL DEFAULT 0"),
        ("execution_control", "deadline", "REAL"),
        ("execution_control", "force_intent", "INTEGER"),
        ("execution_control", "forced", "INTEGER"),
        ("execution_control", "heartbeat_at", "REAL"),
        ("execution_control", "health_stop", "INTEGER DEFAULT 0"),
        ("execution_control", "started_at", "REAL"),
        ("execution_control", "ready_at", "REAL"),
        ("guest_history", "exit_code", "INTEGER"),
        ("guest_history", "execution_id", "TEXT"),
        ("guest_history", "stop_requested_at", "INTEGER"),
        ("guest_history", "termination", "TEXT"),
        ("guest_history", "heartbeat_at", "REAL"),
        ("guest_history", "health_stop", "INTEGER DEFAULT 0"),
        ("guest_history", "started_at", "REAL"),
        ("guest_history", "ready_at", "REAL"),
    ] {
        if !has(table)? {
            continue;
        }
        let mut q = tx.prepare(&format!("PRAGMA table_info({table})"))?;
        let columns = q
            .query_map([], |r| r.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(q);
        if !columns.iter().any(|c| c == name) {
            tx.execute_batch(&format!(
                "ALTER TABLE {table} ADD COLUMN {name} {declaration}"
            ))?;
            if name == "deadline" {
                tx.execute_batch(
                    "UPDATE execution_control SET deadline=requested+3 WHERE requested IS NOT NULL",
                )?;
            }
        }
    }
    tx.commit()?;
    Ok(())
}
