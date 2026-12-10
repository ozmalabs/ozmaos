//! Local durable receipt provider for the pinned generation-management draft.
//!
//! Caller authorization and selected-plan admission are explicit inputs from
//! a trusted local host boundary. Effect dispositions are also inputs: this
//! module does not perform backend work, fencing, or I/O drain. The journal is
//! single-writer and process-crash-oriented; it is not a production authority.

use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const FORMAT: u32 = 1;
const MAX_JOURNAL_BYTES: u64 = 4 * 1024 * 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Mutation {
    Reconcile {
        request_id: String,
        expected_generation: u64,
        plan_revision: String,
    },
    Cancel {
        request_id: String,
        expected_generation: u64,
        plan_revision: String,
    },
    Release {
        request_id: String,
        expected_generation: u64,
    },
}

impl Mutation {
    fn request_id(&self) -> &str {
        match self {
            Self::Reconcile { request_id, .. }
            | Self::Cancel { request_id, .. }
            | Self::Release { request_id, .. } => request_id,
        }
    }
    fn expected_generation(&self) -> u64 {
        match self {
            Self::Reconcile {
                expected_generation,
                ..
            }
            | Self::Cancel {
                expected_generation,
                ..
            }
            | Self::Release {
                expected_generation,
                ..
            } => *expected_generation,
        }
    }
    fn plan_revision(&self) -> Option<&str> {
        match self {
            Self::Reconcile { plan_revision, .. } | Self::Cancel { plan_revision, .. } => {
                Some(plan_revision)
            }
            Self::Release { .. } => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptState {
    Prepared,
    Cutover,
    Released,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectDisposition {
    Prepared,
    Cutover,
    Uncertain,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub request_id: String,
    pub generation: u64,
    pub state: ReceiptState,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    Denied,
    Uncertain,
    Conflict,
    StaleGeneration,
    Ineligible,
    NotFound,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProviderError {
    Io(String),
    InvalidJournal,
    InvalidRequest,
    WriterLocked,
}

impl std::fmt::Display for ProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "generation receipt journal I/O failed: {error}"),
            Self::InvalidJournal => write!(f, "generation receipt journal is invalid"),
            Self::InvalidRequest => write!(f, "generation mutation is invalid"),
            Self::WriterLocked => write!(f, "generation receipt journal already has a writer"),
        }
    }
}
impl std::error::Error for ProviderError {}
impl From<io::Error> for ProviderError {
    fn from(value: io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredReceipt {
    caller_id: String,
    request_id: String,
    mutation: Mutation,
    receipt: Option<Receipt>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    format: u32,
    binding_id: String,
    generation: u64,
    selected_plan: String,
    prepared_plan: Option<String>,
    released: bool,
    history_complete: bool,
    receipts: Vec<StoredReceipt>,
}

pub struct GenerationManager {
    path: PathBuf,
    _writer_lock: WriterLock,
    journal: Journal,
    availability_uncertain: bool,
}

impl GenerationManager {
    pub fn initialize(
        path: impl Into<PathBuf>,
        binding_id: String,
        generation: u64,
        selected_plan: String,
    ) -> Result<Self, ProviderError> {
        if !token(&binding_id) || !token(&selected_plan) {
            return Err(ProviderError::InvalidRequest);
        }
        let path = path.into();
        let writer_lock = WriterLock::acquire(&path, unsafe { libc::geteuid() })?;
        if fs::symlink_metadata(&path).is_ok() {
            return Err(ProviderError::InvalidJournal);
        }
        let manager = Self {
            path,
            _writer_lock: writer_lock,
            journal: Journal {
                format: FORMAT,
                binding_id,
                generation,
                selected_plan,
                prepared_plan: None,
                released: false,
                history_complete: true,
                receipts: Vec::new(),
            },
            availability_uncertain: false,
        };
        manager.persist()?;
        Ok(manager)
    }

    pub fn open(path: impl Into<PathBuf>) -> Result<Self, ProviderError> {
        Self::open_owned(path, unsafe { libc::geteuid() })
    }

    pub fn open_owned(
        path: impl Into<PathBuf>,
        expected_owner_uid: u32,
    ) -> Result<Self, ProviderError> {
        let path = path.into();
        let writer_lock = WriterLock::acquire(&path, expected_owner_uid)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.len() > MAX_JOURNAL_BYTES
            || metadata.permissions().mode() & 0o077 != 0
            || metadata.uid() != expected_owner_uid
        {
            return Err(ProviderError::InvalidJournal);
        }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.take(MAX_JOURNAL_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(ProviderError::InvalidJournal);
        }
        let journal: Journal =
            serde_json::from_slice(&bytes).map_err(|_| ProviderError::InvalidJournal)?;
        validate_journal(&journal)?;
        Ok(Self {
            path,
            _writer_lock: writer_lock,
            journal,
            availability_uncertain: false,
        })
    }

    pub fn generation(&self) -> u64 {
        self.journal.generation
    }
    pub fn binding_id(&self) -> &str {
        &self.journal.binding_id
    }
    pub fn selected_plan(&self) -> &str {
        &self.journal.selected_plan
    }

    /// `authorized` is supplied by the trusted host; false is checked before
    /// replay lookup so revoked callers receive no receipt information.
    pub fn mutate(
        &mut self,
        caller_id: &str,
        authorized: bool,
        mutation: Mutation,
        disposition: EffectDisposition,
    ) -> Result<Result<Receipt, Failure>, ProviderError> {
        if !authorized {
            return Ok(Err(Failure::Denied));
        }
        if self.availability_uncertain {
            return Ok(Err(Failure::Uncertain));
        }
        if !token(caller_id)
            || !token(mutation.request_id())
            || mutation.plan_revision().is_some_and(|plan| !token(plan))
        {
            return Err(ProviderError::InvalidRequest);
        }
        if let Some(prior) = self
            .journal
            .receipts
            .iter()
            .find(|r| r.caller_id == caller_id && r.request_id == mutation.request_id())
        {
            if prior.mutation != mutation {
                return Ok(Err(Failure::Conflict));
            }
            return Ok(prior.receipt.clone().ok_or(Failure::Uncertain));
        }
        if self.journal.receipts.iter().any(|r| r.receipt.is_none()) {
            return Ok(Err(Failure::Uncertain));
        }
        if self.journal.released {
            return Ok(Err(Failure::Ineligible));
        }
        if mutation.expected_generation() != self.journal.generation {
            return Ok(Err(Failure::StaleGeneration));
        }
        if mutation
            .plan_revision()
            .is_some_and(|plan| plan != self.journal.selected_plan)
        {
            return Ok(Err(Failure::Ineligible));
        }

        if disposition == EffectDisposition::Uncertain
            || (!matches!(&mutation, Mutation::Reconcile { .. })
                && disposition == EffectDisposition::Prepared)
        {
            self.journal.receipts.push(StoredReceipt {
                caller_id: caller_id.into(),
                request_id: mutation.request_id().into(),
                mutation,
                receipt: None,
            });
            self.persist_or_hold()?;
            return Ok(Err(Failure::Uncertain));
        }

        let state = match &mutation {
            Mutation::Reconcile { .. } => match disposition {
                EffectDisposition::Uncertain => unreachable!("handled above"),
                EffectDisposition::Prepared => ReceiptState::Prepared,
                EffectDisposition::Cutover => ReceiptState::Cutover,
            },
            Mutation::Cancel { plan_revision, .. } => {
                if self.journal.prepared_plan.as_deref() != Some(plan_revision.as_str()) {
                    return Ok(Err(Failure::Ineligible));
                }
                ReceiptState::Cancelled
            }
            Mutation::Release { .. } => ReceiptState::Released,
        };
        self.commit(caller_id, mutation, state)
    }

    /// Resolve an uncertain mutation only after a caller has independently
    /// inspected the external effect. This records disposition; it proves no
    /// fence, drain, or backend ownership property.
    pub fn resolve_uncertain(
        &mut self,
        caller_id: &str,
        request_id: &str,
        authorized: bool,
        disposition: EffectDisposition,
    ) -> Result<Result<Receipt, Failure>, ProviderError> {
        if !authorized {
            return Ok(Err(Failure::Denied));
        }
        if self.availability_uncertain {
            return Ok(Err(Failure::Uncertain));
        }
        if !token(caller_id) || !token(request_id) {
            return Err(ProviderError::InvalidRequest);
        }
        let Some(index) = self
            .journal
            .receipts
            .iter()
            .position(|r| r.caller_id == caller_id && r.request_id == request_id)
        else {
            return Ok(Err(if self.journal.history_complete {
                Failure::NotFound
            } else {
                Failure::Uncertain
            }));
        };
        if self.journal.receipts[index].receipt.is_some() {
            return Ok(Ok(self.journal.receipts[index].receipt.clone().unwrap()));
        }
        let mutation = self.journal.receipts[index].mutation.clone();
        if mutation.expected_generation() != self.journal.generation {
            return Ok(Err(Failure::Uncertain));
        }
        let state = match (&mutation, disposition) {
            (Mutation::Reconcile { .. }, EffectDisposition::Prepared) => ReceiptState::Prepared,
            (Mutation::Reconcile { .. }, EffectDisposition::Cutover) => ReceiptState::Cutover,
            (Mutation::Cancel { plan_revision, .. }, EffectDisposition::Cutover)
                if self.journal.prepared_plan.as_deref() == Some(plan_revision.as_str()) =>
            {
                ReceiptState::Cancelled
            }
            (Mutation::Release { .. }, EffectDisposition::Cutover) => ReceiptState::Released,
            (_, EffectDisposition::Uncertain) => return Ok(Err(Failure::Uncertain)),
            _ => return Ok(Err(Failure::Uncertain)),
        };
        let receipt = self.receipt_for(&mutation, state)?;
        self.journal.receipts[index].receipt = Some(receipt.clone());
        self.advance_generation(state, &mutation);
        self.persist_or_hold()?;
        Ok(Ok(receipt))
    }

    pub fn inspect(
        &self,
        caller_id: &str,
        request_id: &str,
        authorized: bool,
    ) -> Result<Result<Receipt, Failure>, ProviderError> {
        if !authorized {
            return Ok(Err(Failure::Denied));
        }
        if self.availability_uncertain {
            return Ok(Err(Failure::Uncertain));
        }
        if !token(caller_id) || !token(request_id) {
            return Err(ProviderError::InvalidRequest);
        }
        match self
            .journal
            .receipts
            .iter()
            .find(|r| r.caller_id == caller_id && r.request_id == request_id)
        {
            Some(record) => Ok(record.receipt.clone().ok_or(Failure::Uncertain)),
            None if self.journal.history_complete => Ok(Err(Failure::NotFound)),
            None => Ok(Err(Failure::Uncertain)),
        }
    }

    /// Return a committed cutover receipt only when its durable mutation and
    /// receipt match the transition's request, resulting generation, and plan.
    /// This is a local model join; it does not establish external cutover.
    pub fn verify_transition_receipt(
        &self,
        caller_id: &str,
        request_id: &str,
        target_generation: u64,
        plan_revision: &str,
    ) -> Result<Result<Receipt, Failure>, ProviderError> {
        if self.availability_uncertain {
            return Ok(Err(Failure::Uncertain));
        }
        if !token(caller_id) || !token(request_id) || !token(plan_revision) {
            return Err(ProviderError::InvalidRequest);
        }
        let Some(record) = self
            .journal
            .receipts
            .iter()
            .find(|record| record.caller_id == caller_id && record.request_id == request_id)
        else {
            return Ok(Err(if self.journal.history_complete {
                Failure::NotFound
            } else {
                Failure::Uncertain
            }));
        };
        let Some(receipt) = &record.receipt else {
            return Ok(Err(Failure::Uncertain));
        };
        let matches = matches!(
            &record.mutation,
            Mutation::Reconcile {
                request_id: mutation_id,
                expected_generation,
                plan_revision: mutation_plan,
            }
                if mutation_id == request_id
                    && mutation_plan == plan_revision
                    && expected_generation.checked_add(1) == Some(target_generation)
                    && receipt.request_id == request_id
                    && receipt.generation == target_generation
                    && receipt.state == ReceiptState::Cutover
        );
        if matches {
            Ok(Ok(receipt.clone()))
        } else {
            Ok(Err(Failure::Conflict))
        }
    }

    pub fn set_history_complete(&mut self, complete: bool) -> Result<(), ProviderError> {
        self.journal.history_complete = complete;
        self.persist_or_hold()
    }

    fn commit(
        &mut self,
        caller_id: &str,
        mutation: Mutation,
        state: ReceiptState,
    ) -> Result<Result<Receipt, Failure>, ProviderError> {
        let receipt = self.receipt_for(&mutation, state)?;
        self.journal.receipts.push(StoredReceipt {
            caller_id: caller_id.into(),
            request_id: mutation.request_id().into(),
            mutation: mutation.clone(),
            receipt: Some(receipt.clone()),
        });
        self.advance_generation(state, &mutation);
        self.persist_or_hold()?;
        Ok(Ok(receipt))
    }

    fn receipt_for(
        &self,
        mutation: &Mutation,
        state: ReceiptState,
    ) -> Result<Receipt, ProviderError> {
        let generation = self
            .journal
            .generation
            .checked_add(1)
            .ok_or(ProviderError::InvalidJournal)?;
        Ok(Receipt {
            request_id: mutation.request_id().into(),
            generation,
            state,
        })
    }

    fn advance_generation(&mut self, state: ReceiptState, mutation: &Mutation) {
        self.journal.generation += 1;
        match state {
            ReceiptState::Prepared => {
                self.journal.prepared_plan = mutation.plan_revision().map(str::to_owned)
            }
            ReceiptState::Cutover | ReceiptState::Released | ReceiptState::Cancelled => {
                self.journal.prepared_plan = None
            }
        }
        if state == ReceiptState::Released {
            self.journal.released = true;
        }
    }

    fn persist(&self) -> Result<(), ProviderError> {
        let bytes = serde_json::to_vec(&self.journal).map_err(|_| ProviderError::InvalidJournal)?;
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(ProviderError::InvalidJournal);
        }
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = self
            .path
            .file_name()
            .ok_or(ProviderError::InvalidJournal)?
            .to_string_lossy();
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temp = parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), sequence));
        let result = (|| -> Result<(), ProviderError> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                .open(&temp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temp, &self.path)?;
            File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result
    }

    fn persist_or_hold(&mut self) -> Result<(), ProviderError> {
        match self.persist() {
            Ok(()) => Ok(()),
            Err(error) => {
                self.availability_uncertain = true;
                Err(error)
            }
        }
    }
}

struct WriterLock {
    _file: File,
}

impl WriterLock {
    fn acquire(journal: &Path, expected_owner_uid: u32) -> Result<Self, ProviderError> {
        let mut lock_path = journal.as_os_str().to_os_string();
        lock_path.push(".lock");
        let lock_path = PathBuf::from(lock_path);
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(lock_path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != expected_owner_uid
            || metadata.mode() & 0o777 != 0o600
            || metadata.nlink() != 1
        {
            return Err(ProviderError::InvalidJournal);
        }
        // SAFETY: flock operates on the live descriptor owned by `file`.
        if unsafe {
            libc::flock(
                std::os::fd::AsRawFd::as_raw_fd(&file),
                libc::LOCK_EX | libc::LOCK_NB,
            )
        } == 0
        {
            return Ok(Self { _file: file });
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            Err(ProviderError::WriterLocked)
        } else {
            Err(ProviderError::Io(error.to_string()))
        }
    }
}

fn validate_journal(journal: &Journal) -> Result<(), ProviderError> {
    if journal.format != FORMAT || !token(&journal.binding_id) || !token(&journal.selected_plan) {
        return Err(ProviderError::InvalidJournal);
    }
    let mut keys = std::collections::BTreeSet::new();
    for record in &journal.receipts {
        if !token(&record.caller_id)
            || !token(&record.request_id)
            || record.request_id != record.mutation.request_id()
            || !keys.insert((&record.caller_id, &record.request_id))
        {
            return Err(ProviderError::InvalidJournal);
        }
        if let Some(receipt) = &record.receipt {
            if receipt.request_id != record.request_id
                || receipt.generation == 0
                || receipt.generation > journal.generation
            {
                return Err(ProviderError::InvalidJournal);
            }
        }
    }
    Ok(())
}

fn token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn path() -> PathBuf {
        std::env::temp_dir().join(format!(
            "ozma-gen-manager-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn journal_rejects_a_second_writer_until_the_current_handle_is_dropped() {
        let path = path();
        let first =
            GenerationManager::initialize(&path, "binding-1".into(), 4, "plan-9".into()).unwrap();
        assert_eq!(
            GenerationManager::open(&path).err(),
            Some(ProviderError::WriterLocked)
        );
        drop(first);
        let reopened = GenerationManager::open(&path).unwrap();
        assert_eq!(reopened.generation(), 4);
        drop(reopened);
        let _ = fs::remove_file(&path);
        let mut lock_path = path.as_os_str().to_os_string();
        lock_path.push(".lock");
        let _ = fs::remove_file(PathBuf::from(lock_path));
    }

    #[test]
    fn initialize_rejects_unsafe_preexisting_lock_metadata() {
        let journal = path();
        let lock = PathBuf::from(format!("{}.lock", journal.display()));
        fs::write(&lock, b"").unwrap();
        fs::set_permissions(&lock, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            GenerationManager::initialize(&journal, "binding-1".into(), 4, "plan-9".into()).err(),
            Some(ProviderError::InvalidJournal)
        );
        fs::remove_file(&lock).unwrap();

        fs::write(&lock, b"").unwrap();
        fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
        let actual_uid = unsafe { libc::geteuid() };
        let wrong_uid = if actual_uid == u32::MAX {
            0
        } else {
            actual_uid + 1
        };
        assert_eq!(
            GenerationManager::open_owned(&journal, wrong_uid).err(),
            Some(ProviderError::InvalidJournal)
        );
        fs::remove_file(&lock).unwrap();

        let link_source = path();
        fs::write(&link_source, b"").unwrap();
        fs::hard_link(&link_source, &lock).unwrap();
        fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            GenerationManager::initialize(&journal, "binding-1".into(), 4, "plan-9".into()).err(),
            Some(ProviderError::InvalidJournal)
        );
        fs::remove_file(&lock).unwrap();
        fs::remove_file(link_source).unwrap();
    }

    #[test]
    fn uncertain_reconcile_inspect_exact_replay_and_conflicting_reuse_survive_reopen() {
        let path = path();
        let mut provider =
            GenerationManager::initialize(&path, "binding-1".into(), 4, "plan-9".into()).unwrap();
        let reconcile = Mutation::Reconcile {
            request_id: "move".into(),
            expected_generation: 4,
            plan_revision: "plan-9".into(),
        };
        assert_eq!(
            provider
                .mutate(
                    "caller-A",
                    true,
                    reconcile.clone(),
                    EffectDisposition::Uncertain
                )
                .unwrap(),
            Err(Failure::Uncertain)
        );
        drop(provider);
        let mut provider = GenerationManager::open(&path).unwrap();
        assert_eq!(
            provider.inspect("caller-A", "move", true).unwrap(),
            Err(Failure::Uncertain)
        );
        assert_eq!(
            provider
                .mutate(
                    "caller-A",
                    true,
                    reconcile.clone(),
                    EffectDisposition::Cutover
                )
                .unwrap(),
            Err(Failure::Uncertain)
        );
        assert_eq!(
            provider
                .resolve_uncertain("caller-A", "move", true, EffectDisposition::Cutover)
                .unwrap(),
            Ok(Receipt {
                request_id: "move".into(),
                generation: 5,
                state: ReceiptState::Cutover
            })
        );
        assert_eq!(
            provider
                .mutate("caller-A", true, reconcile, EffectDisposition::Prepared)
                .unwrap(),
            Ok(Receipt {
                request_id: "move".into(),
                generation: 5,
                state: ReceiptState::Cutover
            })
        );
        assert_eq!(
            provider
                .mutate(
                    "caller-A",
                    true,
                    Mutation::Release {
                        request_id: "move".into(),
                        expected_generation: 5
                    },
                    EffectDisposition::Uncertain
                )
                .unwrap(),
            Err(Failure::Conflict)
        );
        assert_eq!(provider.generation(), 5);
        drop(provider);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn scoped_authorization_conflict_stale_plan_cancel_release_and_missing_history() {
        let path = path();
        let mut provider =
            GenerationManager::initialize(&path, "binding-1".into(), 4, "plan-9".into()).unwrap();
        let prep = Mutation::Reconcile {
            request_id: "prepare".into(),
            expected_generation: 4,
            plan_revision: "plan-9".into(),
        };
        assert_eq!(
            provider
                .mutate("caller-A", false, prep.clone(), EffectDisposition::Prepared)
                .unwrap(),
            Err(Failure::Denied)
        );
        assert_eq!(
            provider.inspect("caller-A", "absent", false).unwrap(),
            Err(Failure::Denied)
        );
        assert_eq!(
            provider
                .mutate("caller-A", true, prep, EffectDisposition::Prepared)
                .unwrap()
                .unwrap()
                .state,
            ReceiptState::Prepared
        );
        let cancel = Mutation::Cancel {
            request_id: "cancel".into(),
            expected_generation: 5,
            plan_revision: "plan-9".into(),
        };
        assert_eq!(
            provider
                .mutate(
                    "caller-A",
                    true,
                    cancel.clone(),
                    EffectDisposition::Uncertain
                )
                .unwrap(),
            Err(Failure::Uncertain)
        );
        assert_eq!(
            provider.inspect("caller-A", "cancel", true).unwrap(),
            Err(Failure::Uncertain)
        );
        assert_eq!(
            provider
                .resolve_uncertain("caller-A", "cancel", true, EffectDisposition::Cutover)
                .unwrap()
                .unwrap()
                .state,
            ReceiptState::Cancelled
        );
        assert_eq!(
            provider
                .mutate(
                    "caller-B",
                    true,
                    Mutation::Release {
                        request_id: "stale".into(),
                        expected_generation: 5
                    },
                    EffectDisposition::Cutover
                )
                .unwrap(),
            Err(Failure::StaleGeneration)
        );
        assert_eq!(
            provider.inspect("caller-B", "cancel", true).unwrap(),
            Err(Failure::NotFound)
        );
        provider.set_history_complete(false).unwrap();
        assert_eq!(
            provider.inspect("caller-B", "missing", true).unwrap(),
            Err(Failure::Uncertain)
        );
        assert_eq!(
            provider
                .mutate(
                    "caller-A",
                    true,
                    Mutation::Release {
                        request_id: "release".into(),
                        expected_generation: 6
                    },
                    EffectDisposition::Uncertain
                )
                .unwrap(),
            Err(Failure::Uncertain)
        );
        assert_eq!(
            provider
                .resolve_uncertain("caller-A", "release", true, EffectDisposition::Cutover)
                .unwrap()
                .unwrap()
                .state,
            ReceiptState::Released
        );
        drop(provider);
        let mut reopened = GenerationManager::open(&path).unwrap();
        assert_eq!(
            reopened
                .inspect("caller-A", "release", true)
                .unwrap()
                .unwrap()
                .state,
            ReceiptState::Released
        );
        assert_eq!(
            reopened
                .mutate(
                    "caller-A",
                    true,
                    Mutation::Release {
                        request_id: "after-release".into(),
                        expected_generation: 7,
                    },
                    EffectDisposition::Cutover,
                )
                .unwrap(),
            Err(Failure::Ineligible)
        );
        drop(reopened);
        let _ = fs::remove_file(&path);
    }
}
