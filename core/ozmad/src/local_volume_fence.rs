//! Single-host durable epoch gate for local reference-backend experiments.
//!
//! Every write path must apply its effect inside `with_authorized_write`.
//! The exclusive lock is held across authorization and callback so token
//! advancement cannot overtake an admitted local effect. This journal does
//! not fence arbitrary device handles,
//! remote hosts, cached writes, or effects already accepted by another
//! backend. It is not a distributed or production storage fence.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub enum FenceError {
    Io(io::Error),
    AlreadyInitialized,
    InvalidJournal,
    TokenExhausted,
    StaleToken { supplied: u64, current: u64 },
}

impl std::fmt::Display for FenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "local volume fence I/O failed: {error}"),
            Self::AlreadyInitialized => write!(f, "local volume fence already exists"),
            Self::InvalidJournal => write!(f, "local volume fence journal is invalid"),
            Self::TokenExhausted => write!(f, "local volume fencing token exhausted"),
            Self::StaleToken { supplied, current } => {
                write!(
                    f,
                    "stale fencing token {supplied}; current token is {current}"
                )
            }
        }
    }
}
impl std::error::Error for FenceError {}
impl From<io::Error> for FenceError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// File-backed fencing epoch. The lock serializes processes using this
/// adapter, and each operation reopens the journal so another instance's
/// advance is observed before a write is authorized.
pub struct LocalVolumeFence {
    journal: PathBuf,
    lock: PathBuf,
}

impl LocalVolumeFence {
    /// Create a journal at `path`; refuses to replace an existing journal.
    pub fn initialize(path: impl Into<PathBuf>, initial_token: u64) -> Result<Self, FenceError> {
        let journal = path.into();
        let lock = lock_path(&journal);
        let fence = Self { journal, lock };
        let _guard = fence.lock()?;
        if fs::symlink_metadata(&fence.journal).is_ok() {
            return Err(FenceError::AlreadyInitialized);
        }
        fence.publish(initial_token)?;
        Ok(fence)
    }

    /// Open an existing journal and validate its bounded decimal encoding.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, FenceError> {
        let journal = path.into();
        let fence = Self {
            lock: lock_path(&journal),
            journal,
        };
        let _guard = fence.lock()?;
        fence.read_token()?;
        Ok(fence)
    }

    pub fn current_token(&self) -> Result<u64, FenceError> {
        let _guard = self.lock()?;
        self.read_token()
    }

    /// Persist a strictly newer token before the caller grants the new writer.
    pub fn advance(&self, required_token: u64) -> Result<u64, FenceError> {
        let _guard = self.lock()?;
        let current = self.read_token()?;
        if required_token <= current {
            return Err(FenceError::StaleToken {
                supplied: required_token,
                current,
            });
        }
        self.publish(required_token)?;
        Ok(required_token)
    }

    /// Check a writer token against the latest durable local epoch.
    pub fn authorize_write(&self, writer_token: u64) -> Result<(), FenceError> {
        let _guard = self.lock()?;
        let current = self.read_token()?;
        if writer_token == current {
            Ok(())
        } else {
            Err(FenceError::StaleToken {
                supplied: writer_token,
                current,
            })
        }
    }

    /// Execute one local backend effect while holding the same lock used to
    /// advance the durable epoch. A stale writer is rejected before callback.
    /// The callback must be bounded and must not recursively call this fence.
    pub fn with_authorized_write<T>(
        &self,
        writer_token: u64,
        apply: impl FnOnce() -> T,
    ) -> Result<T, FenceError> {
        let _guard = self.lock()?;
        let current = self.read_token()?;
        if writer_token != current {
            return Err(FenceError::StaleToken {
                supplied: writer_token,
                current,
            });
        }
        Ok(apply())
    }

    fn lock(&self) -> Result<LockGuard, FenceError> {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&self.lock)?;
        loop {
            // SAFETY: flock operates on the live descriptor owned by `file`.
            let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if result == 0 {
                return Ok(LockGuard(file));
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error.into());
            }
        }
    }

    fn read_token(&self) -> Result<u64, FenceError> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&self.journal)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() > 32 {
            return Err(FenceError::InvalidJournal);
        }
        let mut text = String::new();
        // Bound the read itself as well as checking metadata: another process
        // that can mutate this path must not turn a metadata/read race into an
        // unbounded allocation.
        file.take(33).read_to_string(&mut text)?;
        if text.len() > 32 {
            return Err(FenceError::InvalidJournal);
        }
        let token = text.strip_suffix('\n').ok_or(FenceError::InvalidJournal)?;
        if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(FenceError::InvalidJournal);
        }
        token.parse().map_err(|_| FenceError::InvalidJournal)
    }

    fn publish(&self, token: u64) -> Result<(), FenceError> {
        let parent = self
            .journal
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = self
            .journal
            .file_name()
            .ok_or(FenceError::InvalidJournal)?
            .to_string_lossy();
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), sequence));
        let result = (|| -> Result<(), FenceError> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                .open(&temporary)?;
            writeln!(file, "{token}")?;
            file.sync_all()?;
            fs::rename(&temporary, &self.journal)?;
            File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }
}

struct LockGuard(File);
impl Drop for LockGuard {
    fn drop(&mut self) {
        // SAFETY: release the flock held by the descriptor.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn lock_path(journal: &Path) -> PathBuf {
    let mut name = journal.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn path() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "ozma-local-volume-fence-{}-{nonce}",
            std::process::id()
        ))
    }

    #[test]
    fn durable_advance_rejects_stale_existing_and_reopened_writers() {
        let path = path();
        let old_writer = LocalVolumeFence::initialize(&path, 7).unwrap();
        old_writer.authorize_write(7).unwrap();
        assert_eq!(
            old_writer
                .with_authorized_write(7, || "old effect")
                .unwrap(),
            "old effect"
        );

        let coordinator = LocalVolumeFence::open(&path).unwrap();
        assert_eq!(coordinator.advance(8).unwrap(), 8);
        assert!(matches!(
            old_writer.authorize_write(7),
            Err(FenceError::StaleToken {
                supplied: 7,
                current: 8
            })
        ));

        let reopened = LocalVolumeFence::open(&path).unwrap();
        assert_eq!(reopened.current_token().unwrap(), 8);
        assert!(matches!(
            reopened.advance(8),
            Err(FenceError::StaleToken {
                supplied: 8,
                current: 8
            })
        ));
        assert!(matches!(
            reopened.authorize_write(7),
            Err(FenceError::StaleToken {
                supplied: 7,
                current: 8
            })
        ));
        assert!(matches!(
            reopened.with_authorized_write(7, || panic!("stale callback ran")),
            Err(FenceError::StaleToken {
                supplied: 7,
                current: 8
            })
        ));
        assert_eq!(
            reopened.with_authorized_write(8, || "new effect").unwrap(),
            "new effect"
        );

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lock_path(&path));
    }

    #[test]
    fn advance_waits_for_an_admitted_effect_then_fences_that_writer() {
        use std::sync::mpsc;
        use std::time::Duration;

        let path = path();
        let writer = LocalVolumeFence::initialize(&path, 7).unwrap();
        let coordinator = LocalVolumeFence::open(&path).unwrap();
        let (effect_entered_tx, effect_entered_rx) = mpsc::channel();
        let (finish_effect_tx, finish_effect_rx) = mpsc::channel();
        let writer_thread = std::thread::spawn(move || {
            writer.with_authorized_write(7, || {
                effect_entered_tx.send(()).unwrap();
                finish_effect_rx.recv().unwrap();
            })
        });
        effect_entered_rx.recv().unwrap();

        let (advance_started_tx, advance_started_rx) = mpsc::channel();
        let (advance_done_tx, advance_done_rx) = mpsc::channel();
        let advance_thread = std::thread::spawn(move || {
            advance_started_tx.send(()).unwrap();
            let result = coordinator.advance(8);
            advance_done_tx.send(()).unwrap();
            result
        });
        advance_started_rx.recv().unwrap();

        // The callback owns the same flock needed by `advance`. A successful
        // advance before the effect completes would allow an epoch transition
        // to overtake a write that was already authorized under token 7.
        assert!(advance_done_rx
            .recv_timeout(Duration::from_millis(50))
            .is_err());
        finish_effect_tx.send(()).unwrap();
        writer_thread.join().unwrap().unwrap();
        assert_eq!(advance_thread.join().unwrap().unwrap(), 8);

        let stale_writer = LocalVolumeFence::open(&path).unwrap();
        assert!(matches!(
            stale_writer.with_authorized_write(7, || panic!("stale callback ran")),
            Err(FenceError::StaleToken {
                supplied: 7,
                current: 8
            })
        ));

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lock_path(&path));
    }

    #[test]
    fn oversized_journal_is_rejected() {
        let path = path();
        fs::write(&path, "7".repeat(33)).unwrap();
        let fence = LocalVolumeFence::open(&path);
        assert!(matches!(fence, Err(FenceError::InvalidJournal)));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lock_path(&path));
    }
}
