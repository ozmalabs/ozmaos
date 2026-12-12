//! Windows native-process provider for the 2C workload lifecycle.
//!
//! This is a development host adapter. Its immutable launch registry is
//! supplied by host policy and is deliberately separate from signed pipe
//! client catalogs. Requests select only a digest already present there.

use super::WindowsWorkloadLifecycleProviderFactory;
use super::{
    check_settings_sidecar, map_private_settings_error, map_sqlite_error,
    validate_settings_database_path,
};

use ozmaos_broker_contracts::BrokerFault;
use ozmaos_core_runtime_services::{
    WorkloadBackend, WorkloadDesiredPhase, WorkloadFailureCode, WorkloadGetDesired,
    WorkloadGetObserved, WorkloadGetProvider, WorkloadGetResponse, WorkloadMutationDisposition,
    WorkloadMutationExecution, WorkloadMutationResponse, WorkloadObservedPhase,
    WorkloadRequirements, WorkloadStopProvider, WorkloadStopRequest, WorkloadSubmitProvider,
    WorkloadSubmitRequest,
};
use ozmaos_session_contracts::AppSessionContext;
use rusqlite::limits::Limit as SqliteLimit;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs::OpenOptions;
use std::io::Read;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, GetExitCodeProcess, ResumeThread, TerminateProcess, WaitForSingleObject,
    CREATE_SUSPENDED, INFINITE, PROCESS_INFORMATION, STARTUPINFOW,
};

const WORKLOAD_SQLITE_SCHEMA_VERSION: i64 = 1;
const WORKLOAD_SQLITE_MAX_BYTES: u64 = 128 * 1024 * 1024;
const WORKLOAD_SQLITE_MAX_ROW_BYTES: i32 = 1_100_000;
const WORKLOAD_SQLITE_MAX_RECORDS: i64 = 4096;
const WORKLOAD_SQLITE_MAX_RECEIPTS: i64 = 4096;
const WORKLOAD_META_SCHEMA: &str =
    "CREATE TABLE workload_meta (singleton INTEGER NOT NULL PRIMARY KEY CHECK(singleton=1), store_revision INTEGER NOT NULL CHECK(store_revision>=0)) WITHOUT ROWID";
const WORKLOAD_RECORDS_SCHEMA: &str =
    "CREATE TABLE workload_records (workload_id TEXT NOT NULL PRIMARY KEY, owner TEXT NOT NULL, app_instance TEXT NOT NULL, session_id TEXT NOT NULL, workload_revision INTEGER NOT NULL CHECK(workload_revision>0), backend TEXT NOT NULL CHECK(backend='native_process'), artifact_digest TEXT NOT NULL, desired_phase TEXT NOT NULL CHECK(desired_phase IN ('running','stopped')), observation TEXT NOT NULL CHECK(observation IN ('active','lost','failed','stopped')), failure TEXT CHECK(failure IS NULL OR failure IN ('start_failed','process_exited')), admission_reservation_id TEXT) WITHOUT ROWID";
const WORKLOAD_RECEIPTS_SCHEMA: &str =
    "CREATE TABLE workload_receipts (owner TEXT NOT NULL, app_instance TEXT NOT NULL, session_id TEXT NOT NULL, request_id TEXT NOT NULL, operation TEXT NOT NULL CHECK(operation IN ('submit','stop')), request_hash BLOB NOT NULL CHECK(length(request_hash)=32), store_revision INTEGER NOT NULL CHECK(store_revision>0), workload_revision INTEGER NOT NULL CHECK(workload_revision>0), PRIMARY KEY(owner,app_instance,session_id,request_id)) WITHOUT ROWID";

/// Fixed host-selected invocation for an exact artifact digest. No request
/// field can alter its image, arguments, or working directory.
#[derive(Debug, Clone)]
pub struct NativeProcessLaunch {
    pub image: PathBuf,
    pub arguments: Vec<OsString>,
    pub working_directory: Option<PathBuf>,
}

/// Host-owned exact digest -> invocation mapping. Keep this registry separate
/// from catalogs used to authenticate pipe clients.
#[derive(Debug, Clone, Default)]
pub struct NativeProcessLaunchRegistry {
    entries: BTreeMap<String, NativeProcessLaunch>,
    ambiguous_digests: BTreeSet<String>,
}

impl NativeProcessLaunchRegistry {
    pub fn new(entries: impl IntoIterator<Item = (String, NativeProcessLaunch)>) -> Self {
        let mut registry = Self::default();
        for (digest, launch) in entries {
            registry.insert(digest, launch);
        }
        registry
    }

    pub fn insert(&mut self, artifact_digest: String, launch: NativeProcessLaunch) {
        if self.ambiguous_digests.contains(&artifact_digest) {
            return;
        }
        if self.entries.remove(&artifact_digest).is_some() {
            // A duplicate trusted mapping is ambiguous, so deny this digest
            // regardless of insertion order instead of silently replacing it.
            self.ambiguous_digests.insert(artifact_digest);
        } else {
            self.entries.insert(artifact_digest, launch);
        }
    }
}

#[derive(Clone)]
pub struct WindowsWorkloadProcessManager {
    registry: Arc<NativeProcessLaunchRegistry>,
    state: Arc<Mutex<State>>,
}

impl WindowsWorkloadProcessManager {
    pub fn new(registry: NativeProcessLaunchRegistry) -> Self {
        Self {
            registry: Arc::new(registry),
            state: Arc::new(Mutex::new(State::default())),
        }
    }

    /// Open a service-owned workload journal. The path is explicit trusted
    /// configuration and is never accepted from a workload request. SQLite
    /// reopens paths rather than a prevalidated handle, so path replacement
    /// races remain possible; FULL sync is not a power-loss qualification.
    pub fn open_sqlite(
        path: impl AsRef<Path>,
        registry: NativeProcessLaunchRegistry,
    ) -> Result<Self, BrokerFault> {
        let path = path.as_ref();
        // A no-sharing service lock prevents a second manager from confusing
        // still-live handles with a previous process's Lost workloads.
        let open_lock = acquire_workload_open_lock(path)?;
        let mut connection = open_workload_database(path)?;
        let mut state = load_workload_state(&mut connection)?;
        state.journal = Some(Arc::new(Mutex::new(connection)));
        state.journal_path = Some(path.to_path_buf());
        state._open_lock = Some(open_lock);
        Ok(Self {
            registry: Arc::new(registry),
            state: Arc::new(Mutex::new(state)),
        })
    }
}

impl WindowsWorkloadLifecycleProviderFactory for WindowsWorkloadProcessManager {
    fn get_provider_for_authorized_session(
        &self,
        _session: &super::AuthorizedWindowsSession,
    ) -> Box<dyn WorkloadGetProvider> {
        Box::new(self.clone())
    }

    fn submit_provider_for_authorized_session(
        &self,
        _session: &super::AuthorizedWindowsSession,
    ) -> Box<dyn WorkloadSubmitProvider> {
        Box::new(self.clone())
    }

    fn stop_provider_for_authorized_session(
        &self,
        _session: &super::AuthorizedWindowsSession,
    ) -> Box<dyn WorkloadStopProvider> {
        Box::new(self.clone())
    }
}

fn open_workload_database(path: &Path) -> Result<Connection, BrokerFault> {
    validate_settings_database_path(path, true).map_err(map_private_settings_error)?;
    let existed = match std::fs::symlink_metadata(path) {
        Ok(metadata)
            if metadata.is_file()
                && metadata.len() > 0
                && metadata.len() <= WORKLOAD_SQLITE_MAX_BYTES =>
        {
            true
        }
        Ok(_) => return Err(BrokerFault::Unavailable),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => return Err(BrokerFault::Unavailable),
    };
    check_settings_sidecar(path, "-wal", !existed).map_err(map_private_settings_error)?;
    check_settings_sidecar(path, "-shm", !existed).map_err(map_private_settings_error)?;

    let connection = Connection::open(path).map_err(map_journal_sqlite_error)?;
    connection
        .busy_timeout(std::time::Duration::from_secs(2))
        .map_err(map_journal_sqlite_error)?;
    connection
        .set_limit(
            SqliteLimit::SQLITE_LIMIT_LENGTH,
            WORKLOAD_SQLITE_MAX_ROW_BYTES,
        )
        .map_err(map_journal_sqlite_error)?;
    connection
        .execute_batch(
            "PRAGMA foreign_keys=ON;
             PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             PRAGMA trusted_schema=OFF;",
        )
        .map_err(map_journal_sqlite_error)?;
    if existed {
        validate_workload_database(&connection)?;
    } else {
        let transaction = connection
            .unchecked_transaction()
            .map_err(map_journal_sqlite_error)?;
        transaction
            .execute_batch(&format!(
                "{}; {}; {}; INSERT INTO workload_meta(singleton,store_revision) VALUES(1,0); PRAGMA user_version={};",
                WORKLOAD_META_SCHEMA,
                WORKLOAD_RECORDS_SCHEMA,
                WORKLOAD_RECEIPTS_SCHEMA,
                WORKLOAD_SQLITE_SCHEMA_VERSION
            ))
            .map_err(map_journal_sqlite_error)?;
        transaction.commit().map_err(map_journal_sqlite_error)?;
    }

    let pages: i64 = connection
        .query_row("PRAGMA page_count", [], |row| row.get(0))
        .map_err(map_journal_sqlite_error)?;
    let page_size: i64 = connection
        .query_row("PRAGMA page_size", [], |row| row.get(0))
        .map_err(map_journal_sqlite_error)?;
    if page_size <= 0 {
        return Err(BrokerFault::Unavailable);
    }
    let max_pages = (WORKLOAD_SQLITE_MAX_BYTES / page_size as u64) as i64;
    connection
        .pragma_update(None, "max_page_count", max_pages)
        .map_err(map_journal_sqlite_error)?;
    if pages < 0
        || pages > max_pages
        || pages
            .checked_mul(page_size)
            .is_none_or(|bytes| bytes as u64 > WORKLOAD_SQLITE_MAX_BYTES)
    {
        return Err(BrokerFault::Unavailable);
    }
    let journal_mode: String = connection
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .map_err(map_journal_sqlite_error)?;
    let synchronous: i64 = connection
        .query_row("PRAGMA synchronous", [], |row| row.get(0))
        .map_err(map_journal_sqlite_error)?;
    if !journal_mode.eq_ignore_ascii_case("wal") || synchronous != 2 {
        return Err(BrokerFault::Unavailable);
    }
    validate_settings_database_path(path, false).map_err(map_private_settings_error)?;
    check_settings_sidecar(path, "-wal", false).map_err(map_private_settings_error)?;
    check_settings_sidecar(path, "-shm", false).map_err(map_private_settings_error)?;
    Ok(connection)
}

fn acquire_workload_open_lock(database_path: &Path) -> Result<std::fs::File, BrokerFault> {
    let mut lock_name = database_path.as_os_str().to_os_string();
    lock_name.push(".workload-lock");
    let lock_path = PathBuf::from(lock_name);
    validate_settings_database_path(&lock_path, true).map_err(map_private_settings_error)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .share_mode(0)
        .open(&lock_path)
        .map_err(|_| BrokerFault::Unavailable)?;
    validate_settings_database_path(&lock_path, false).map_err(map_private_settings_error)?;
    Ok(lock)
}

fn validate_workload_journal_path(path: &Path) -> Result<(), BrokerFault> {
    validate_settings_database_path(path, false).map_err(map_private_settings_error)?;
    check_settings_sidecar(path, "-wal", false).map_err(map_private_settings_error)?;
    check_settings_sidecar(path, "-shm", false).map_err(map_private_settings_error)
}

fn validate_workload_database(connection: &Connection) -> Result<(), BrokerFault> {
    let user_version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(map_journal_sqlite_error)?;
    if user_version != WORKLOAD_SQLITE_SCHEMA_VERSION {
        return Err(BrokerFault::Unavailable);
    }
    let integrity: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(map_journal_sqlite_error)?;
    if integrity != "ok" {
        return Err(BrokerFault::Unavailable);
    }
    let mut statement = connection
        .prepare(
            "SELECT type,name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .map_err(|_| BrokerFault::Unavailable)?;
    let entries = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })
        .map_err(map_journal_sqlite_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_journal_sqlite_error)?;
    let expected = [
        ("workload_meta", WORKLOAD_META_SCHEMA),
        ("workload_records", WORKLOAD_RECORDS_SCHEMA),
        ("workload_receipts", WORKLOAD_RECEIPTS_SCHEMA),
    ];
    if entries.len() != expected.len()
        || expected.iter().any(|(expected_name, expected_sql)| {
            !entries.iter().any(|(kind, name, sql)| {
                kind == "table"
                    && name == expected_name
                    && sql
                        .as_deref()
                        .is_some_and(|actual| normalize_sql(actual) == normalize_sql(expected_sql))
            })
        })
    {
        return Err(BrokerFault::Unavailable);
    }
    connection
        .prepare("SELECT singleton,store_revision FROM workload_meta LIMIT 0")
        .map_err(|_| BrokerFault::Unavailable)?;
    connection
        .prepare("SELECT workload_id,owner,app_instance,session_id,workload_revision,backend,artifact_digest,desired_phase,observation,failure,admission_reservation_id FROM workload_records LIMIT 0")
        .map_err(|_| BrokerFault::Unavailable)?;
    connection
        .prepare("SELECT owner,app_instance,session_id,request_id,operation,request_hash,store_revision,workload_revision FROM workload_receipts LIMIT 0")
        .map_err(|_| BrokerFault::Unavailable)?;
    Ok(())
}

fn normalize_sql(sql: &str) -> String {
    sql.chars()
        .filter(|character| !character.is_ascii_whitespace() && *character != ';')
        .flat_map(char::to_lowercase)
        .collect()
}

fn load_workload_state(connection: &mut Connection) -> Result<State, BrokerFault> {
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_journal_sqlite_error)?;
    let store_revision: i64 = transaction
        .query_row(
            "SELECT store_revision FROM workload_meta WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .map_err(map_journal_sqlite_error)?;
    if store_revision < 0 {
        return Err(BrokerFault::Unavailable);
    }
    let mut state = State {
        store_revision: store_revision as u64,
        ..State::default()
    };
    let record_count: i64 = transaction
        .query_row("SELECT count(*) FROM workload_records", [], |row| {
            row.get(0)
        })
        .map_err(map_journal_sqlite_error)?;
    let receipt_count: i64 = transaction
        .query_row("SELECT count(*) FROM workload_receipts", [], |row| {
            row.get(0)
        })
        .map_err(map_journal_sqlite_error)?;
    if !(0..=WORKLOAD_SQLITE_MAX_RECORDS).contains(&record_count)
        || !(0..=WORKLOAD_SQLITE_MAX_RECEIPTS).contains(&receipt_count)
    {
        return Err(BrokerFault::Unavailable);
    }
    let mut statement = transaction
        .prepare("SELECT workload_id,owner,app_instance,session_id,workload_revision,artifact_digest,desired_phase,observation,failure,admission_reservation_id FROM workload_records ORDER BY workload_id")
        .map_err(map_journal_sqlite_error)?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, Option<String>>(8)?,
                row.get::<_, Option<String>>(9)?,
            ))
        })
        .map_err(map_journal_sqlite_error)?;
    for row in rows {
        let (
            id,
            owner,
            app_instance,
            session_id,
            revision,
            artifact_digest,
            phase,
            observation,
            failure,
            admission,
        ) = row.map_err(map_journal_sqlite_error)?;
        if revision <= 0 || revision as u64 > state.store_revision {
            return Err(BrokerFault::Unavailable);
        }
        let phase = match phase.as_str() {
            "running" => WorkloadDesiredPhase::Running,
            "stopped" => WorkloadDesiredPhase::Stopped,
            _ => return Err(BrokerFault::Unavailable),
        };
        let stored_observation = PersistedObservation::parse(&observation)?;
        if (stored_observation == PersistedObservation::Failed
            && failure.as_deref() != Some("start_failed"))
            || (stored_observation != PersistedObservation::Failed && failure.is_some())
            || (phase == WorkloadDesiredPhase::Stopped
                && stored_observation == PersistedObservation::Active)
        {
            return Err(BrokerFault::Unavailable);
        }
        ozmaos_core_runtime_services::validate_workload_id(&id)?;
        if artifact_digest.len() != 64
            || !artifact_digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(BrokerFault::Unavailable);
        }
        let binding = Binding {
            owner: owner.clone(),
            app_instance: app_instance.clone(),
            session: session_id.clone(),
        };
        binding.validate()?;
        let observation = if phase == WorkloadDesiredPhase::Running {
            PersistedObservation::Lost
        } else {
            stored_observation
        };
        let record = Record {
            binding,
            desired: WorkloadGetDesired {
                id: id.clone(),
                revision: revision as u64,
                backend: WorkloadBackend::NativeProcess,
                phase,
                artifact_digest,
                requirements: WorkloadRequirements::default(),
                admission_reservation_id: admission,
            },
            process: None,
            job: None,
            observation,
        };
        if state.records.insert(id, record).is_some() {
            return Err(BrokerFault::Unavailable);
        }
    }
    drop(statement);
    if state.records.len() as i64 > WORKLOAD_SQLITE_MAX_RECORDS {
        return Err(BrokerFault::Unavailable);
    }
    let mut statement = transaction
        .prepare("SELECT owner,app_instance,session_id,request_id,operation,request_hash,store_revision,workload_revision FROM workload_receipts ORDER BY owner,app_instance,session_id,request_id")
        .map_err(map_journal_sqlite_error)?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Vec<u8>>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, i64>(7)?,
            ))
        })
        .map_err(map_journal_sqlite_error)?;
    for row in rows {
        let (
            owner,
            app_instance,
            session_id,
            request_id,
            operation,
            request_hash,
            receipt_store,
            receipt_workload,
        ) = row.map_err(map_journal_sqlite_error)?;
        let request_hash: [u8; 32] = request_hash
            .try_into()
            .map_err(|_| BrokerFault::Unavailable)?;
        if !matches!(operation.as_str(), "submit" | "stop")
            || receipt_store <= 0
            || receipt_workload <= 0
            || receipt_store as u64 > state.store_revision
            || receipt_workload as u64 > state.store_revision
        {
            return Err(BrokerFault::Unavailable);
        }
        let binding = Binding {
            owner,
            app_instance,
            session: session_id,
        };
        binding.validate()?;
        replay_key(binding.clone(), &request_id)?;
        let response = mutation_response(receipt_store as u64, receipt_workload as u64, false);
        state.replay.insert(
            ReplayKey {
                binding,
                request_id,
            },
            ReplayReceipt {
                request_hash,
                response,
            },
        );
    }
    drop(statement);
    if state.replay.len() as i64 > WORKLOAD_SQLITE_MAX_RECEIPTS {
        return Err(BrokerFault::Unavailable);
    }
    // The rows above are fully parsed and cross-checked before we persist the
    // process-loss transition. Failure leaves the prior journal unchanged.
    transaction
        .execute(
            "UPDATE workload_records SET observation='lost', failure=NULL WHERE desired_phase='running'",
            [],
        )
        .map_err(map_journal_sqlite_error)?;
    transaction.commit().map_err(map_journal_sqlite_error)?;
    Ok(state)
}

fn map_journal_sqlite_error(error: rusqlite::Error) -> BrokerFault {
    map_private_settings_error(map_sqlite_error(error))
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Binding {
    owner: String,
    app_instance: String,
    session: String,
}

impl Binding {
    fn validate(&self) -> Result<(), BrokerFault> {
        let session = AppSessionContext {
            app_instance: self.app_instance.clone(),
            session: self.session.clone(),
            owner: self.owner.clone(),
            artifact_sha256: None,
            settings: None,
        };
        session
            .validate_contract()
            .map_err(|_| BrokerFault::Unavailable)
    }
}

impl TryFrom<&AppSessionContext> for Binding {
    type Error = BrokerFault;

    fn try_from(value: &AppSessionContext) -> Result<Self, Self::Error> {
        value.validate_contract().map_err(|_| BrokerFault::Denied)?;
        Ok(Self {
            owner: value.owner.clone(),
            app_instance: value.app_instance.clone(),
            session: value.session.clone(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ReplayKey {
    binding: Binding,
    request_id: String,
}

#[derive(Clone)]
struct ReplayReceipt {
    request_hash: [u8; 32],
    response: WorkloadMutationResponse,
}

#[derive(Default)]
struct State {
    store_revision: u64,
    records: BTreeMap<String, Record>,
    replay: BTreeMap<ReplayKey, ReplayReceipt>,
    journal: Option<Arc<Mutex<Connection>>>,
    journal_path: Option<PathBuf>,
    _open_lock: Option<std::fs::File>,
}

struct Record {
    binding: Binding,
    desired: WorkloadGetDesired,
    process: Option<OwnedHandle>,
    job: Option<OwnedHandle>,
    observation: PersistedObservation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PersistedObservation {
    Active,
    Lost,
    Failed,
    Stopped,
}

impl PersistedObservation {
    fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Lost => "lost",
            Self::Failed => "failed",
            Self::Stopped => "stopped",
        }
    }

    fn parse(value: &str) -> Result<Self, BrokerFault> {
        match value {
            "active" => Ok(Self::Active),
            "lost" => Ok(Self::Lost),
            "failed" => Ok(Self::Failed),
            "stopped" => Ok(Self::Stopped),
            _ => Err(BrokerFault::Unavailable),
        }
    }
}

struct OwnedHandle(HANDLE);

struct StagedChild {
    process: Option<OwnedHandle>,
    thread: Option<OwnedHandle>,
    job: Option<OwnedHandle>,
}

impl StagedChild {
    fn into_process_handles(mut self) -> (OwnedHandle, OwnedHandle) {
        self.thread.take();
        (self.process.take().unwrap(), self.job.take().unwrap())
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

// Windows HANDLE values are process-global kernel object handles and are safe
// to move between threads as long as ownership remains unique.
unsafe impl Send for OwnedHandle {}

impl WorkloadGetProvider for WindowsWorkloadProcessManager {
    fn get(
        &mut self,
        session: &AppSessionContext,
        workload_id: &str,
    ) -> Result<WorkloadGetResponse, BrokerFault> {
        let binding = Binding::try_from(session)?;
        let state = self.state.lock().map_err(|_| BrokerFault::Unavailable)?;
        let record = state
            .records
            .get(workload_id)
            .ok_or(BrokerFault::NotFound)?;
        if record.binding != binding {
            return Err(BrokerFault::NotFound);
        }
        let (phase, failure) = observe(record)?;
        Ok(WorkloadGetResponse {
            store_revision: state.store_revision,
            desired: record.desired.clone(),
            observed: WorkloadGetObserved {
                phase,
                applied_revision: (phase == WorkloadObservedPhase::Running
                    && record.desired.phase == WorkloadDesiredPhase::Running)
                    .then_some(record.desired.revision),
                failure,
            },
        })
    }
}

impl WorkloadSubmitProvider for WindowsWorkloadProcessManager {
    fn submit(
        &mut self,
        session: &AppSessionContext,
        request_id: &str,
        request: &WorkloadSubmitRequest,
    ) -> Result<WorkloadMutationResponse, BrokerFault> {
        if request.backend != WorkloadBackend::NativeProcess {
            return Err(BrokerFault::Unsupported);
        }
        let binding = Binding::try_from(session)?;
        let key = replay_key(binding.clone(), request_id)?;
        let hash = request_hash("submit", request)?;
        let mut state = self.state.lock().map_err(|_| BrokerFault::Unavailable)?;
        if let Some(journal) = state.journal.clone() {
            let path = state.journal_path.clone().ok_or(BrokerFault::Unavailable)?;
            validate_workload_journal_path(&path)?;
            let mut connection = journal.lock().map_err(|_| BrokerFault::Unavailable)?;
            let (response, record, replayed) = durable_submit(
                &mut connection,
                &self.registry,
                &binding,
                &key,
                hash,
                request,
                true,
            )?;
            state.store_revision = state.store_revision.max(response.store_revision);
            if let Some(record) = record {
                state.records.insert(request.workload_id.clone(), record);
            }
            state.replay.insert(
                key,
                ReplayReceipt {
                    request_hash: hash,
                    response: response.clone(),
                },
            );
            validate_workload_journal_path(&path)?;
            return Ok(WorkloadMutationResponse {
                replayed,
                ..response
            });
        }
        if let Some(replay) = state.replay.get(&key) {
            return replay_result(replay, hash);
        }
        if request.expected_store_revision != state.store_revision {
            return Err(BrokerFault::Conflict);
        }
        if let Some(existing) = state.records.get(&request.workload_id) {
            return Err(if existing.binding == binding {
                BrokerFault::Conflict
            } else {
                BrokerFault::NotFound
            });
        }
        let store_revision = state
            .store_revision
            .checked_add(1)
            .ok_or(BrokerFault::Unavailable)?;
        let launch = self
            .registry
            .entries
            .get(&request.artifact_digest)
            .ok_or(BrokerFault::Denied)?;
        // Keep a read handle open with write/delete sharing denied through
        // CreateProcessW to reduce path replacement races. CreateProcessW
        // accepts a path, not this file handle, so Windows does not provide a
        // cryptographic guarantee that it loads these exact hashed bytes.
        let _verified_image = verify_image_digest(launch, &request.artifact_digest)?;
        let mut staged = create_contained_suspended(launch)?;
        let workload_revision = 1;
        let response = mutation_response(store_revision, workload_revision, false);
        state.store_revision = store_revision;
        state.records.insert(
            request.workload_id.clone(),
            Record {
                binding,
                desired: WorkloadGetDesired {
                    id: request.workload_id.clone(),
                    revision: workload_revision,
                    backend: WorkloadBackend::NativeProcess,
                    phase: WorkloadDesiredPhase::Running,
                    artifact_digest: request.artifact_digest.clone(),
                    requirements: WorkloadRequirements::default(),
                    admission_reservation_id: None,
                },
                process: None,
                job: None,
                observation: PersistedObservation::Active,
            },
        );
        state.replay.insert(
            key,
            ReplayReceipt {
                request_hash: hash,
                response: response.clone(),
            },
        );
        let resumed = resume_staged(&mut staged);
        let (process, job) = staged.into_process_handles();
        let record = state.records.get_mut(&request.workload_id).unwrap();
        record.process = Some(process);
        record.job = Some(job);
        if !resumed {
            record.observation = PersistedObservation::Failed;
        }
        Ok(response)
    }
}

impl WorkloadStopProvider for WindowsWorkloadProcessManager {
    fn stop(
        &mut self,
        session: &AppSessionContext,
        request_id: &str,
        request: &WorkloadStopRequest,
    ) -> Result<WorkloadMutationResponse, BrokerFault> {
        let binding = Binding::try_from(session)?;
        let key = replay_key(binding.clone(), request_id)?;
        let hash = request_hash("stop", request)?;
        let mut state = self.state.lock().map_err(|_| BrokerFault::Unavailable)?;
        if let Some(journal) = state.journal.clone() {
            let path = state.journal_path.clone().ok_or(BrokerFault::Unavailable)?;
            validate_workload_journal_path(&path)?;
            let mut connection = journal.lock().map_err(|_| BrokerFault::Unavailable)?;
            let (response, replayed, current_store, current_workload, desired_phase, observation) =
                durable_stop(
                    &mut connection,
                    &binding,
                    &key,
                    hash,
                    request,
                    &mut state.records,
                )?;
            if let Some(record) = state.records.get_mut(&request.workload_id) {
                record.desired.phase = desired_phase;
                record.desired.revision = current_workload;
                record.observation = observation;
            }
            state.store_revision = current_store;
            state.replay.insert(
                key,
                ReplayReceipt {
                    request_hash: hash,
                    response: response.clone(),
                },
            );
            validate_workload_journal_path(&path)?;
            return Ok(WorkloadMutationResponse {
                replayed,
                ..response
            });
        }
        if let Some(replay) = state.replay.get(&key) {
            return replay_result(replay, hash);
        }
        let next_store_revision = state
            .store_revision
            .checked_add(1)
            .ok_or(BrokerFault::Unavailable)?;
        let current = state
            .records
            .get(&request.workload_id)
            .ok_or(BrokerFault::NotFound)?;
        if current.binding != binding {
            return Err(BrokerFault::NotFound);
        }
        if current.desired.revision != request.expected_workload_revision {
            return Err(BrokerFault::Conflict);
        }
        let next_workload_revision = current
            .desired
            .revision
            .checked_add(1)
            .ok_or(BrokerFault::Unavailable)?;
        let record = state
            .records
            .get_mut(&request.workload_id)
            .ok_or(BrokerFault::NotFound)?;
        let next_observation = match record.observation {
            PersistedObservation::Lost => PersistedObservation::Lost,
            _ => {
                let job = record.job.as_ref().ok_or(BrokerFault::Uncertain)?;
                let process = record.process.as_ref().ok_or(BrokerFault::Uncertain)?;
                if job_active_processes(job.0)? != 0 {
                    if unsafe { TerminateJobObject(job.0, 1) } == 0 {
                        return Err(BrokerFault::Unavailable);
                    }
                    if unsafe { WaitForSingleObject(process.0, INFINITE) } != WAIT_OBJECT_0 {
                        return Err(BrokerFault::Uncertain);
                    }
                    wait_for_job_empty(job.0, std::time::Duration::from_secs(30))?;
                }
                PersistedObservation::Stopped
            }
        };
        record.desired.revision = next_workload_revision;
        record.desired.phase = WorkloadDesiredPhase::Stopped;
        record.observation = next_observation;
        let response = mutation_response(next_store_revision, next_workload_revision, false);
        state.store_revision = next_store_revision;
        state.replay.insert(
            key,
            ReplayReceipt {
                request_hash: hash,
                response: response.clone(),
            },
        );
        Ok(response)
    }
}

fn durable_submit(
    connection: &mut Connection,
    registry: &NativeProcessLaunchRegistry,
    binding: &Binding,
    key: &ReplayKey,
    request_hash: [u8; 32],
    request: &WorkloadSubmitRequest,
    resume_process: bool,
) -> Result<(WorkloadMutationResponse, Option<Record>, bool), BrokerFault> {
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_journal_sqlite_error)?;
    if let Some(replay) = read_replay(&transaction, key)? {
        let response = replay_result(&replay, request_hash)?;
        return Ok((response, None, true));
    }
    let store_revision = read_store_revision(&transaction)?;
    if request.expected_store_revision != store_revision {
        return Err(BrokerFault::Conflict);
    }
    let existing = transaction
        .query_row(
            "SELECT owner,app_instance,session_id FROM workload_records WHERE workload_id=?1",
            [&request.workload_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .optional()
        .map_err(map_journal_sqlite_error)?;
    if let Some((owner, app_instance, session_id)) = existing {
        return Err(
            if owner == binding.owner
                && app_instance == binding.app_instance
                && session_id == binding.session
            {
                BrokerFault::Conflict
            } else {
                BrokerFault::NotFound
            },
        );
    }
    ensure_journal_capacity(&transaction, true)?;
    let next_store_revision = store_revision
        .checked_add(1)
        .filter(|revision| *revision <= i64::MAX as u64)
        .ok_or(BrokerFault::Unavailable)?;
    let launch = registry
        .entries
        .get(&request.artifact_digest)
        .ok_or(BrokerFault::Denied)?;
    // Create suspended and assign before the durable commit. Closing this
    // job kills the child if any journal write or commit fails.
    let _verified_image = verify_image_digest(launch, &request.artifact_digest)?;
    let mut staged = create_contained_suspended(launch)?;
    let workload_revision = 1;
    let response = mutation_response(next_store_revision, workload_revision, false);
    let write_result = (|| {
        transaction
            .execute(
                "INSERT INTO workload_records(workload_id,owner,app_instance,session_id,workload_revision,backend,artifact_digest,desired_phase,observation,failure,admission_reservation_id) VALUES(?1,?2,?3,?4,?5,'native_process',?6,'running','active',NULL,NULL)",
                params![
                    request.workload_id,
                    binding.owner,
                    binding.app_instance,
                    binding.session,
                    workload_revision as i64,
                    request.artifact_digest,
                ],
            )
            .map_err(map_journal_sqlite_error)?;
        transaction
            .execute(
                "UPDATE workload_meta SET store_revision=?1 WHERE singleton=1",
                [next_store_revision as i64],
            )
            .map_err(map_journal_sqlite_error)?;
        insert_replay(&transaction, key, "submit", request_hash, &response)
    })();
    if let Err(error) = write_result {
        return Err(if terminate_staged(&staged).is_err() {
            BrokerFault::Uncertain
        } else {
            error
        });
    }
    if transaction.commit().is_err() {
        let _ = terminate_staged(&staged);
        return Err(BrokerFault::Uncertain);
    }

    let resumed = if resume_process {
        resume_staged(&mut staged)
    } else {
        let _ = terminate_staged(&staged);
        false
    };
    let observation = if resumed {
        PersistedObservation::Active
    } else if resume_process {
        PersistedObservation::Failed
    } else {
        PersistedObservation::Lost
    };
    if !resumed && resume_process {
        if let Ok(update) = connection.transaction_with_behavior(TransactionBehavior::Immediate) {
            let _ = update.execute(
                "UPDATE workload_records SET observation='failed',failure='start_failed' WHERE workload_id=?1",
                [&request.workload_id],
            );
            let _ = update.commit();
        }
    }
    let (process, job) = staged.into_process_handles();
    Ok((
        response,
        Some(Record {
            binding: binding.clone(),
            desired: WorkloadGetDesired {
                id: request.workload_id.clone(),
                revision: workload_revision,
                backend: WorkloadBackend::NativeProcess,
                phase: WorkloadDesiredPhase::Running,
                artifact_digest: request.artifact_digest.clone(),
                requirements: WorkloadRequirements::default(),
                admission_reservation_id: None,
            },
            process: Some(process),
            job: Some(job),
            observation,
        }),
        false,
    ))
}

fn durable_stop(
    connection: &mut Connection,
    binding: &Binding,
    key: &ReplayKey,
    request_hash: [u8; 32],
    request: &WorkloadStopRequest,
    records: &BTreeMap<String, Record>,
) -> Result<
    (
        WorkloadMutationResponse,
        bool,
        u64,
        u64,
        WorkloadDesiredPhase,
        PersistedObservation,
    ),
    BrokerFault,
> {
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_journal_sqlite_error)?;
    if let Some(replay) = read_replay(&transaction, key)? {
        let response = replay_result(&replay, request_hash)?;
        let row = read_record_revision(&transaction, &request.workload_id)?;
        if row.0 != *binding {
            return Err(BrokerFault::NotFound);
        }
        let current_store = read_store_revision(&transaction)?;
        return Ok((response, true, current_store, row.1, row.2, row.3));
    }
    let store_revision = read_store_revision(&transaction)?;
    let next_store_revision = store_revision
        .checked_add(1)
        .filter(|revision| *revision <= i64::MAX as u64)
        .ok_or(BrokerFault::Unavailable)?;
    let (stored_binding, current_revision, current_phase, current_observation) =
        read_record_revision(&transaction, &request.workload_id)?;
    if stored_binding != *binding {
        return Err(BrokerFault::NotFound);
    }
    if current_revision != request.expected_workload_revision {
        return Err(BrokerFault::Conflict);
    }
    let next_workload_revision = current_revision
        .checked_add(1)
        .filter(|revision| *revision <= i64::MAX as u64)
        .ok_or(BrokerFault::Unavailable)?;
    ensure_journal_capacity(&transaction, false)?;

    let next_observation = if current_observation == PersistedObservation::Lost {
        // The previous process was not recoverable after restart. Persist the
        // stop intent without claiming that an OS process effect occurred.
        PersistedObservation::Lost
    } else {
        let record = records
            .get(&request.workload_id)
            .ok_or(BrokerFault::Uncertain)?;
        if record.binding != *binding || record.desired.revision != current_revision {
            return Err(BrokerFault::Uncertain);
        }
        let job = record.job.as_ref().ok_or(BrokerFault::Uncertain)?;
        let process = record.process.as_ref().ok_or(BrokerFault::Uncertain)?;
        if job_active_processes(job.0)? > 0 {
            if unsafe { TerminateJobObject(job.0, 1) } == 0 {
                return Err(BrokerFault::Unavailable);
            }
            if unsafe { WaitForSingleObject(process.0, INFINITE) } != WAIT_OBJECT_0 {
                return Err(BrokerFault::Uncertain);
            }
            wait_for_job_empty(job.0, std::time::Duration::from_secs(30))?;
        }
        PersistedObservation::Stopped
    };
    let response = mutation_response(next_store_revision, next_workload_revision, false);
    transaction
        .execute(
            "UPDATE workload_records SET workload_revision=?1,desired_phase='stopped',observation=?2,failure=NULL WHERE workload_id=?3",
            params![
                next_workload_revision as i64,
                next_observation.as_str(),
                request.workload_id,
            ],
        )
        .map_err(|_| BrokerFault::Uncertain)?;
    transaction
        .execute(
            "UPDATE workload_meta SET store_revision=?1 WHERE singleton=1",
            [next_store_revision as i64],
        )
        .map_err(|_| BrokerFault::Uncertain)?;
    insert_replay(&transaction, key, "stop", request_hash, &response)
        .map_err(|_| BrokerFault::Uncertain)?;
    transaction.commit().map_err(|_| BrokerFault::Uncertain)?;
    let _ = current_phase;
    Ok((
        response,
        false,
        next_store_revision,
        next_workload_revision,
        WorkloadDesiredPhase::Stopped,
        next_observation,
    ))
}

fn read_store_revision(connection: &Connection) -> Result<u64, BrokerFault> {
    let revision: i64 = connection
        .query_row(
            "SELECT store_revision FROM workload_meta WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .map_err(map_journal_sqlite_error)?;
    if revision < 0 {
        Err(BrokerFault::Unavailable)
    } else {
        Ok(revision as u64)
    }
}

fn read_replay(
    connection: &Connection,
    key: &ReplayKey,
) -> Result<Option<ReplayReceipt>, BrokerFault> {
    let stored = connection
        .query_row(
            "SELECT request_hash,store_revision,workload_revision FROM workload_receipts WHERE owner=?1 AND app_instance=?2 AND session_id=?3 AND request_id=?4",
            params![key.binding.owner, key.binding.app_instance, key.binding.session, key.request_id],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?)),
        )
        .optional()
        .map_err(map_journal_sqlite_error)?;
    let Some((hash, store_revision, workload_revision)) = stored else {
        return Ok(None);
    };
    let request_hash: [u8; 32] = hash.try_into().map_err(|_| BrokerFault::Unavailable)?;
    if store_revision <= 0 || workload_revision <= 0 {
        return Err(BrokerFault::Unavailable);
    }
    Ok(Some(ReplayReceipt {
        request_hash,
        response: mutation_response(store_revision as u64, workload_revision as u64, false),
    }))
}

fn read_record_revision(
    connection: &Connection,
    workload_id: &str,
) -> Result<(Binding, u64, WorkloadDesiredPhase, PersistedObservation), BrokerFault> {
    let row = connection
        .query_row(
            "SELECT owner,app_instance,session_id,workload_revision,desired_phase,observation FROM workload_records WHERE workload_id=?1",
            [workload_id],
            |row| Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
            )),
        )
        .optional()
        .map_err(map_journal_sqlite_error)?
        .ok_or(BrokerFault::NotFound)?;
    if row.3 <= 0 {
        return Err(BrokerFault::Unavailable);
    }
    let phase = match row.4.as_str() {
        "running" => WorkloadDesiredPhase::Running,
        "stopped" => WorkloadDesiredPhase::Stopped,
        _ => return Err(BrokerFault::Unavailable),
    };
    Ok((
        Binding {
            owner: row.0,
            app_instance: row.1,
            session: row.2,
        },
        row.3 as u64,
        phase,
        PersistedObservation::parse(&row.5)?,
    ))
}

fn ensure_journal_capacity(connection: &Connection, new_record: bool) -> Result<(), BrokerFault> {
    let record_count: i64 = connection
        .query_row("SELECT count(*) FROM workload_records", [], |row| {
            row.get(0)
        })
        .map_err(map_journal_sqlite_error)?;
    let receipt_count: i64 = connection
        .query_row("SELECT count(*) FROM workload_receipts", [], |row| {
            row.get(0)
        })
        .map_err(map_journal_sqlite_error)?;
    if (new_record && record_count >= WORKLOAD_SQLITE_MAX_RECORDS)
        || receipt_count >= WORKLOAD_SQLITE_MAX_RECEIPTS
    {
        Err(BrokerFault::ResourceExhausted)
    } else {
        Ok(())
    }
}

fn insert_replay(
    connection: &Connection,
    key: &ReplayKey,
    operation: &str,
    request_hash: [u8; 32],
    response: &WorkloadMutationResponse,
) -> Result<(), BrokerFault> {
    let store_revision =
        i64::try_from(response.store_revision).map_err(|_| BrokerFault::Unavailable)?;
    let workload_revision =
        i64::try_from(response.workload_revision).map_err(|_| BrokerFault::Unavailable)?;
    connection
        .execute(
            "INSERT INTO workload_receipts(owner,app_instance,session_id,request_id,operation,request_hash,store_revision,workload_revision) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                key.binding.owner,
                key.binding.app_instance,
                key.binding.session,
                key.request_id,
                operation,
                request_hash.as_slice(),
                store_revision,
                workload_revision,
            ],
        )
        .map_err(map_journal_sqlite_error)?;
    Ok(())
}

fn observe(
    record: &Record,
) -> Result<(WorkloadObservedPhase, Option<WorkloadFailureCode>), BrokerFault> {
    match record.observation {
        PersistedObservation::Lost => return Ok((WorkloadObservedPhase::Lost, None)),
        PersistedObservation::Failed => {
            return Ok((
                WorkloadObservedPhase::Failed,
                Some(WorkloadFailureCode::StartFailed),
            ));
        }
        PersistedObservation::Stopped => return Ok((WorkloadObservedPhase::Stopped, None)),
        PersistedObservation::Active => {}
    }
    let job = record.job.as_ref().ok_or(BrokerFault::Uncertain)?;
    let process = record.process.as_ref().ok_or(BrokerFault::Uncertain)?;
    // A workload is observed stopped only after its entire job tree exits;
    // the leader can exit while descendants remain active.
    if job_active_processes(job.0)? == 0 {
        let mut exit_code = 0;
        if unsafe { GetExitCodeProcess(process.0, &mut exit_code) } == 0 {
            return Err(BrokerFault::Unavailable);
        }
        return Ok((
            WorkloadObservedPhase::Stopped,
            Some(WorkloadFailureCode::ProcessExited),
        ));
    }
    Ok((WorkloadObservedPhase::Running, None))
}

fn job_active_processes(job: HANDLE) -> Result<u32, BrokerFault> {
    let mut accounting: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { zeroed() };
    let queried = unsafe {
        QueryInformationJobObject(
            job,
            JobObjectBasicAccountingInformation,
            &mut accounting as *mut _ as *mut _,
            size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
            null_mut(),
        )
    };
    if queried == 0 {
        Err(last_error())
    } else {
        Ok(accounting.ActiveProcesses)
    }
}

fn wait_for_job_empty(job: HANDLE, timeout: std::time::Duration) -> Result<(), BrokerFault> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if job_active_processes(job)? == 0 {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(BrokerFault::Uncertain);
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn create_contained_suspended(launch: &NativeProcessLaunch) -> Result<StagedChild, BrokerFault> {
    let mut job_attributes: SECURITY_ATTRIBUTES = unsafe { zeroed() };
    job_attributes.nLength = size_of::<SECURITY_ATTRIBUTES>() as u32;
    job_attributes.bInheritHandle = 0;
    let job_handle = unsafe { CreateJobObjectW(&job_attributes, null()) };
    if job_handle.is_null() {
        return Err(last_error());
    }
    let job = OwnedHandle(job_handle);
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            &limits as *const _ as *const _,
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    } == 0
    {
        return Err(last_error());
    }

    let image: Vec<u16> = launch
        .image
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut command = make_command_line(&launch.image, &launch.arguments);
    let directory: Option<Vec<u16>> = launch
        .working_directory
        .as_ref()
        .map(|path| path.as_os_str().encode_wide().chain(Some(0)).collect());
    let mut startup: STARTUPINFOW = unsafe { zeroed() };
    startup.cb = size_of::<STARTUPINFOW>() as u32;
    let mut info: PROCESS_INFORMATION = unsafe { zeroed() };
    let created = unsafe {
        CreateProcessW(
            image.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_SUSPENDED,
            null(),
            directory.as_ref().map_or(null(), |value| value.as_ptr()),
            &startup,
            &mut info,
        )
    };
    if created == 0 {
        return Err(last_error());
    }
    let process = OwnedHandle(info.hProcess);
    let thread = OwnedHandle(info.hThread);
    if unsafe { AssignProcessToJobObject(job.0, process.0) } == 0 {
        let error = unsafe { GetLastError() };
        unsafe {
            TerminateProcess(process.0, 1);
            WaitForSingleObject(process.0, INFINITE);
        }
        return Err(map_win32_error(error));
    }
    Ok(StagedChild {
        process: Some(process),
        thread: Some(thread),
        job: Some(job),
    })
}

fn resume_staged(staged: &mut StagedChild) -> bool {
    let thread = staged.thread.take().expect("staged thread handle");
    let previous_suspend_count = unsafe { ResumeThread(thread.0) };
    drop(thread);
    if previous_suspend_count != 1 {
        let _ = terminate_staged(staged);
        false
    } else {
        true
    }
}

fn terminate_staged(staged: &StagedChild) -> Result<(), BrokerFault> {
    let process = staged.process.as_ref().ok_or(BrokerFault::Uncertain)?;
    let job = staged.job.as_ref().ok_or(BrokerFault::Uncertain)?;
    if job_active_processes(job.0)? > 0 && unsafe { TerminateJobObject(job.0, 1) } == 0 {
        let error = unsafe { GetLastError() };
        if unsafe { TerminateProcess(process.0, 1) } == 0 {
            return Err(map_win32_error(error));
        }
    }
    if unsafe { WaitForSingleObject(process.0, INFINITE) } != WAIT_OBJECT_0 {
        return Err(BrokerFault::Uncertain);
    }
    wait_for_job_empty(job.0, std::time::Duration::from_secs(30))
}

fn verify_image_digest(
    launch: &NativeProcessLaunch,
    expected_digest: &str,
) -> Result<std::fs::File, BrokerFault> {
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&launch.image)
        .map_err(|_| BrokerFault::Denied)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer).map_err(|_| BrokerFault::Denied)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let digest = hasher.finalize();
    let actual = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    if actual != expected_digest {
        return Err(BrokerFault::Denied);
    }
    Ok(file)
}

fn make_command_line(image: &PathBuf, args: &[OsString]) -> Vec<u16> {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(image.as_os_str());
    argv.extend(args.iter().map(OsString::as_os_str));
    let mut result = Vec::new();
    for (index, arg) in argv.iter().enumerate() {
        if index != 0 {
            result.push(b' ' as u16);
        }
        quote_arg(arg, &mut result);
    }
    result.push(0);
    result
}

fn quote_arg(arg: &OsStr, out: &mut Vec<u16>) {
    let input: Vec<u16> = arg.encode_wide().collect();
    out.push(b'"' as u16);
    let mut slashes = 0usize;
    for unit in input {
        if unit == b'\\' as u16 {
            slashes += 1;
            continue;
        }
        if unit == b'"' as u16 {
            out.extend(std::iter::repeat(b'\\' as u16).take(slashes * 2 + 1));
            out.push(unit);
        } else {
            out.extend(std::iter::repeat(b'\\' as u16).take(slashes));
            out.push(unit);
        }
        slashes = 0;
    }
    out.extend(std::iter::repeat(b'\\' as u16).take(slashes * 2));
    out.push(b'"' as u16);
}

fn replay_key(binding: Binding, request_id: &str) -> Result<ReplayKey, BrokerFault> {
    if request_id.is_empty()
        || request_id.len() > 128
        || request_id.bytes().any(|b| b.is_ascii_control())
    {
        return Err(BrokerFault::InvalidRequest);
    }
    Ok(ReplayKey {
        binding,
        request_id: request_id.to_owned(),
    })
}

fn request_hash<T: Serialize>(operation: &str, request: &T) -> Result<[u8; 32], BrokerFault> {
    let request = serde_json::to_vec(request).map_err(|_| BrokerFault::InvalidRequest)?;
    let mut hash = Sha256::new();
    hash.update(operation.as_bytes());
    hash.update([0]);
    hash.update(request);
    Ok(hash.finalize().into())
}

fn replay_result(
    replay: &ReplayReceipt,
    hash: [u8; 32],
) -> Result<WorkloadMutationResponse, BrokerFault> {
    if replay.request_hash != hash {
        return Err(BrokerFault::InvalidRequest);
    }
    let mut response = replay.response.clone();
    response.replayed = true;
    Ok(response)
}

fn mutation_response(
    store_revision: u64,
    workload_revision: u64,
    replayed: bool,
) -> WorkloadMutationResponse {
    WorkloadMutationResponse {
        disposition: WorkloadMutationDisposition::DesiredCommitted,
        execution: WorkloadMutationExecution::Pending,
        store_revision,
        workload_revision,
        replayed,
    }
}

fn last_error() -> BrokerFault {
    map_win32_error(unsafe { GetLastError() })
}

fn map_win32_error(error: u32) -> BrokerFault {
    if error == 5 {
        BrokerFault::Denied
    } else {
        BrokerFault::Unavailable
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DATABASE: AtomicU64 = AtomicU64::new(0);

    struct TestDatabase {
        directory: PathBuf,
        path: PathBuf,
    }

    impl TestDatabase {
        fn new() -> Self {
            let profile = std::env::var_os("USERPROFILE")
                .map(PathBuf::from)
                .expect("Windows test account must provide USERPROFILE");
            let sequence = NEXT_DATABASE.fetch_add(1, Ordering::Relaxed);
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let directory = profile.join(format!(
                ".ozmaos-workload-journal-{}-{sequence}-{nonce}",
                std::process::id()
            ));
            std::fs::create_dir(&directory).expect("create workload test directory");
            secure_test_directory(&directory);
            Self {
                path: directory.join("workload.sqlite"),
                directory,
            }
        }
    }

    impl Drop for TestDatabase {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }

    fn secure_test_directory(path: &Path) {
        let root = crate::process_user_sid(unsafe {
            windows_sys::Win32::System::Threading::GetCurrentProcess()
        })
        .unwrap();
        let mut sid_text = std::ptr::null_mut();
        assert_ne!(
            unsafe {
                crate::ConvertSidToStringSidW(root.as_ptr().cast_mut().cast(), &mut sid_text)
            },
            0
        );
        let _sid_text = crate::SecurityDescriptorAllocation(sid_text.cast());
        let length = unsafe {
            (0..crate::MAX_SID_BYTES)
                .position(|index| *sid_text.add(index) == 0)
                .unwrap()
        };
        let sid =
            String::from_utf16(unsafe { std::slice::from_raw_parts(sid_text, length) }).unwrap();
        let sddl = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{sid})");
        let sddl: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut descriptor = std::ptr::null_mut();
        assert_ne!(
            unsafe {
                crate::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    crate::SDDL_REVISION_1,
                    &mut descriptor,
                    std::ptr::null_mut(),
                )
            },
            0
        );
        let _descriptor = crate::SecurityDescriptorAllocation(descriptor.cast());
        let mut present = 0;
        let mut dacl = std::ptr::null_mut();
        let mut defaulted = 0;
        assert_ne!(
            unsafe {
                crate::GetSecurityDescriptorDacl(
                    descriptor,
                    &mut present,
                    &mut dacl,
                    &mut defaulted,
                )
            },
            0
        );
        assert_ne!(present, 0);
        let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        assert_eq!(
            unsafe {
                crate::SetNamedSecurityInfoW(
                    path.as_ptr(),
                    crate::SE_FILE_OBJECT,
                    windows_sys::Win32::Security::DACL_SECURITY_INFORMATION
                        | windows_sys::Win32::Security::PROTECTED_DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    dacl,
                    std::ptr::null_mut(),
                )
            },
            0
        );
    }

    fn test_session(owner: &str, app: &str, session: &str) -> AppSessionContext {
        AppSessionContext {
            app_instance: app.to_owned(),
            session: session.to_owned(),
            owner: owner.to_owned(),
            artifact_sha256: None,
            settings: None,
        }
    }

    fn long_running_launch() -> NativeProcessLaunch {
        fixture_launch("launch_tree_child_fixture")
    }

    fn fixture_launch(test_name: &str) -> NativeProcessLaunch {
        NativeProcessLaunch {
            image: std::env::current_exe().unwrap(),
            arguments: vec![
                OsString::from("--exact"),
                OsString::from(format!("workload_process::tests::{test_name}")),
                OsString::from("--ignored"),
            ],
            working_directory: None,
        }
    }

    fn digest_path(path: &std::path::Path) -> String {
        let digest = Sha256::digest(std::fs::read(path).unwrap());
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn launch_is_bound_replay_safe_and_stopped_before_commit() {
        let launch = long_running_launch();
        let digest = digest_path(&launch.image);
        let registry = NativeProcessLaunchRegistry::new([(digest.clone(), launch)]);
        let mut manager = WindowsWorkloadProcessManager::new(registry);
        let session = test_session("owner-a", "app-a", "session-a");
        let submit = WorkloadSubmitRequest {
            workload_id: "workload-a".to_owned(),
            expected_store_revision: 0,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: digest,
        };
        let response = manager.submit(&session, "submit-1", &submit).unwrap();
        assert_eq!(response.store_revision, 1);
        assert_eq!(response.workload_revision, 1);
        assert!(
            manager
                .submit(&session, "submit-1", &submit)
                .unwrap()
                .replayed
        );
        let mut changed_request = submit.clone();
        changed_request.expected_store_revision = 9;
        assert_eq!(
            manager.submit(&session, "submit-1", &changed_request),
            Err(BrokerFault::InvalidRequest)
        );
        assert_eq!(
            manager.submit(&session, "stale-store", &submit),
            Err(BrokerFault::Conflict)
        );
        assert_eq!(
            manager.get(&session, "workload-a").unwrap().observed.phase,
            WorkloadObservedPhase::Running
        );

        assert_eq!(
            manager.get(&test_session("owner-b", "app-a", "session-a"), "workload-a"),
            Err(BrokerFault::NotFound)
        );
        assert_eq!(
            manager.get(&test_session("owner-a", "app-b", "session-a"), "workload-a"),
            Err(BrokerFault::NotFound)
        );
        assert_eq!(
            manager.get(&test_session("owner-a", "app-a", "session-b"), "workload-a"),
            Err(BrokerFault::NotFound)
        );
        let stop = WorkloadStopRequest {
            workload_id: "workload-a".to_owned(),
            expected_workload_revision: 1,
        };
        assert_eq!(
            manager.stop(
                &test_session("owner-a", "app-b", "session-a"),
                "foreign-stop",
                &stop
            ),
            Err(BrokerFault::NotFound)
        );
        let stopped = manager.stop(&session, "stop-1", &stop).unwrap();
        assert_eq!(stopped.store_revision, 2);
        assert_eq!(stopped.workload_revision, 2);
        assert_eq!(
            manager.get(&session, "workload-a").unwrap().observed.phase,
            WorkloadObservedPhase::Stopped
        );
        assert!(manager.stop(&session, "stop-1", &stop).unwrap().replayed);
    }

    #[test]
    fn sqlite_reopen_preserves_replay_and_never_relaunches_lost_processes() {
        let database = TestDatabase::new();
        let launch = long_running_launch();
        let digest = digest_path(&launch.image);
        let registry = NativeProcessLaunchRegistry::new([(digest.clone(), launch)]);
        let session = test_session("owner-db", "app-db", "session-db");
        let submit = WorkloadSubmitRequest {
            workload_id: "durable-workload".to_owned(),
            expected_store_revision: 0,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: digest,
        };
        let first = {
            let mut manager =
                WindowsWorkloadProcessManager::open_sqlite(&database.path, registry.clone())
                    .unwrap();
            manager.submit(&session, "durable-submit", &submit).unwrap()
        };
        assert_eq!(first.store_revision, 1);

        let mut reopened =
            WindowsWorkloadProcessManager::open_sqlite(&database.path, registry.clone()).unwrap();
        let recovered = reopened.get(&session, "durable-workload").unwrap();
        assert_eq!(recovered.desired.phase, WorkloadDesiredPhase::Running);
        assert_eq!(recovered.observed.phase, WorkloadObservedPhase::Lost);
        assert!(
            reopened
                .submit(&session, "durable-submit", &submit)
                .unwrap()
                .replayed
        );
        let recovered_record = reopened
            .state
            .lock()
            .unwrap()
            .records
            .get("durable-workload")
            .unwrap()
            .process
            .is_none();
        assert!(recovered_record, "replay must not create another process");

        let stop = WorkloadStopRequest {
            workload_id: "durable-workload".to_owned(),
            expected_workload_revision: 1,
        };
        let stopped = reopened.stop(&session, "durable-stop", &stop).unwrap();
        assert_eq!(stopped.store_revision, 2);
        assert_eq!(stopped.workload_revision, 2);
        let observed = reopened.get(&session, "durable-workload").unwrap();
        assert_eq!(observed.desired.phase, WorkloadDesiredPhase::Stopped);
        assert_eq!(observed.observed.phase, WorkloadObservedPhase::Lost);
        assert!(
            reopened
                .stop(&session, "durable-stop", &stop)
                .unwrap()
                .replayed
        );
        let second_stop = WorkloadStopRequest {
            workload_id: "durable-workload".to_owned(),
            expected_workload_revision: 2,
        };
        assert_eq!(
            reopened
                .stop(&session, "durable-stop-second", &second_stop)
                .unwrap()
                .workload_revision,
            3
        );
        assert!(
            reopened
                .stop(&session, "durable-stop", &stop)
                .unwrap()
                .replayed
        );
        assert_eq!(
            reopened
                .get(&session, "durable-workload")
                .unwrap()
                .desired
                .revision,
            3,
            "replaying an older stop receipt must not regress current desired state"
        );
        assert_eq!(
            reopened
                .get(&session, "durable-workload")
                .unwrap()
                .store_revision,
            3,
            "replay must preserve the current global store revision"
        );
        drop(reopened);

        let mut final_open =
            WindowsWorkloadProcessManager::open_sqlite(&database.path, registry).unwrap();
        let final_state = final_open.get(&session, "durable-workload").unwrap();
        assert_eq!(final_state.desired.phase, WorkloadDesiredPhase::Stopped);
        assert_eq!(final_state.desired.revision, 3);
        assert_eq!(final_state.observed.phase, WorkloadObservedPhase::Lost);
        assert!(
            final_open
                .stop(&session, "durable-stop", &stop)
                .unwrap()
                .replayed
        );
    }

    #[test]
    fn commit_before_resume_cut_recovers_lost_and_replays_without_launch() {
        let database = TestDatabase::new();
        let launch = long_running_launch();
        let digest = digest_path(&launch.image);
        let registry = NativeProcessLaunchRegistry::new([(digest.clone(), launch)]);
        let session = test_session("owner-cut-resume", "app-cut-resume", "session-cut-resume");
        let request = WorkloadSubmitRequest {
            workload_id: "commit-before-resume".to_owned(),
            expected_store_revision: 0,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: digest,
        };
        let manager =
            WindowsWorkloadProcessManager::open_sqlite(&database.path, registry.clone()).unwrap();
        let binding = Binding::try_from(&session).unwrap();
        let key = replay_key(binding.clone(), "cut-submit").unwrap();
        let hash = request_hash("submit", &request).unwrap();
        let journal = manager.state.lock().unwrap().journal.clone().unwrap();
        let (response, record, replayed) = durable_submit(
            &mut journal.lock().unwrap(),
            &registry,
            &binding,
            &key,
            hash,
            &request,
            false,
        )
        .unwrap();
        assert!(!replayed);
        assert_eq!(response.store_revision, 1);
        let record = record.unwrap();
        assert_eq!(record.observation, PersistedObservation::Lost);
        assert_eq!(
            job_active_processes(record.job.as_ref().unwrap().0).unwrap(),
            0
        );
        drop(record);
        drop(journal);
        drop(manager);

        let mut reopened =
            WindowsWorkloadProcessManager::open_sqlite(&database.path, registry).unwrap();
        assert_eq!(
            reopened
                .get(&session, "commit-before-resume")
                .unwrap()
                .observed
                .phase,
            WorkloadObservedPhase::Lost
        );
        assert!(
            reopened
                .submit(&session, "cut-submit", &request)
                .unwrap()
                .replayed
        );
        assert_eq!(reopened.state.lock().unwrap().store_revision, 1);
        assert!(reopened
            .state
            .lock()
            .unwrap()
            .records
            .get("commit-before-resume")
            .unwrap()
            .process
            .is_none());
    }

    #[test]
    fn sqlite_manager_open_is_exclusive_while_jobs_are_owned() {
        let database = TestDatabase::new();
        let first = WindowsWorkloadProcessManager::open_sqlite(
            &database.path,
            NativeProcessLaunchRegistry::default(),
        )
        .unwrap();
        assert_eq!(
            WindowsWorkloadProcessManager::open_sqlite(
                &database.path,
                NativeProcessLaunchRegistry::default(),
            )
            .err(),
            Some(BrokerFault::Unavailable)
        );
        drop(first);
        assert!(WindowsWorkloadProcessManager::open_sqlite(
            &database.path,
            NativeProcessLaunchRegistry::default(),
        )
        .is_ok());
    }

    #[test]
    fn failed_journal_write_terminates_suspended_child_without_record() {
        let database = TestDatabase::new();
        let launch = long_running_launch();
        let digest = digest_path(&launch.image);
        let mut manager = WindowsWorkloadProcessManager::open_sqlite(
            &database.path,
            NativeProcessLaunchRegistry::new([(digest.clone(), launch)]),
        )
        .unwrap();
        let journal = manager.state.lock().unwrap().journal.clone().unwrap();
        journal.lock().unwrap().execute_batch(
            "CREATE TRIGGER reject_workload_insert BEFORE INSERT ON workload_records BEGIN SELECT RAISE(ABORT,'injected submit write failure'); END;"
        ).unwrap();
        let session = test_session("owner-cut", "app-cut", "session-cut");
        let request = WorkloadSubmitRequest {
            workload_id: "must-not-commit".to_owned(),
            expected_store_revision: 0,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: digest,
        };
        assert!(manager.submit(&session, "write-fault", &request).is_err());
        assert!(!manager
            .state
            .lock()
            .unwrap()
            .records
            .contains_key("must-not-commit"));
        journal
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER reject_workload_insert")
            .unwrap();
        drop(journal);
        drop(manager);
        let reopened = WindowsWorkloadProcessManager::open_sqlite(
            &database.path,
            NativeProcessLaunchRegistry::default(),
        )
        .unwrap();
        assert_eq!(reopened.state.lock().unwrap().store_revision, 0);
        assert!(!reopened
            .state
            .lock()
            .unwrap()
            .records
            .contains_key("must-not-commit"));
    }

    #[test]
    fn stop_journal_failure_after_termination_is_uncertain_and_retryable() {
        let database = TestDatabase::new();
        let launch = long_running_launch();
        let digest = digest_path(&launch.image);
        let mut manager = WindowsWorkloadProcessManager::open_sqlite(
            &database.path,
            NativeProcessLaunchRegistry::new([(digest.clone(), launch)]),
        )
        .unwrap();
        let session = test_session("owner-stop-cut", "app-stop-cut", "session-stop-cut");
        manager
            .submit(
                &session,
                "stop-cut-submit",
                &WorkloadSubmitRequest {
                    workload_id: "stop-cut-workload".to_owned(),
                    expected_store_revision: 0,
                    backend: WorkloadBackend::NativeProcess,
                    artifact_digest: digest,
                },
            )
            .unwrap();
        let journal = manager.state.lock().unwrap().journal.clone().unwrap();
        journal.lock().unwrap().execute_batch(
            "CREATE TRIGGER reject_stop BEFORE UPDATE OF desired_phase ON workload_records WHEN NEW.desired_phase='stopped' BEGIN SELECT RAISE(ABORT,'injected stop write failure'); END;"
        ).unwrap();
        let stop = WorkloadStopRequest {
            workload_id: "stop-cut-workload".to_owned(),
            expected_workload_revision: 1,
        };
        assert_eq!(
            manager.stop(&session, "stop-cut-request", &stop),
            Err(BrokerFault::Uncertain)
        );
        assert_eq!(
            manager
                .get(&session, "stop-cut-workload")
                .unwrap()
                .observed
                .phase,
            WorkloadObservedPhase::Stopped,
            "the child was terminated before its stopped state failed to journal"
        );
        journal
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER reject_stop")
            .unwrap();
        let response = manager.stop(&session, "stop-cut-request", &stop).unwrap();
        assert_eq!(response.store_revision, 2);
        assert_eq!(response.workload_revision, 2);
        assert_eq!(
            manager
                .get(&session, "stop-cut-workload")
                .unwrap()
                .observed
                .phase,
            WorkloadObservedPhase::Stopped
        );
    }

    #[test]
    fn malformed_journal_is_not_mutated_during_failed_open() {
        let database = TestDatabase::new();
        let launch = long_running_launch();
        let digest = digest_path(&launch.image);
        let mut manager = WindowsWorkloadProcessManager::open_sqlite(
            &database.path,
            NativeProcessLaunchRegistry::new([(digest.clone(), launch)]),
        )
        .unwrap();
        let session = test_session("owner-corrupt", "app-corrupt", "session-corrupt");
        manager
            .submit(
                &session,
                "corrupt-submit",
                &WorkloadSubmitRequest {
                    workload_id: "corrupt-workload".to_owned(),
                    expected_store_revision: 0,
                    backend: WorkloadBackend::NativeProcess,
                    artifact_digest: digest,
                },
            )
            .unwrap();
        drop(manager);
        let connection = Connection::open(&database.path).unwrap();
        connection
            .execute_batch("PRAGMA ignore_check_constraints=ON; UPDATE workload_records SET owner=char(1) WHERE workload_id='corrupt-workload';")
            .unwrap();
        drop(connection);
        assert!(WindowsWorkloadProcessManager::open_sqlite(
            &database.path,
            NativeProcessLaunchRegistry::default(),
        )
        .is_err());
        let connection = Connection::open(&database.path).unwrap();
        let observation: String = connection
            .query_row(
                "SELECT observation FROM workload_records WHERE workload_id='corrupt-workload'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            observation, "active",
            "failed validation must not write Lost"
        );
    }

    #[test]
    fn unknown_journal_schema_fails_closed_without_reset() {
        let database = TestDatabase::new();
        let connection = Connection::open(&database.path).unwrap();
        connection
            .execute_batch("CREATE TABLE foreign_schema(value TEXT); PRAGMA user_version=99;")
            .unwrap();
        drop(connection);
        assert!(WindowsWorkloadProcessManager::open_sqlite(
            &database.path,
            NativeProcessLaunchRegistry::default(),
        )
        .is_err());
        let connection = Connection::open(&database.path).unwrap();
        let version: i64 = connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, 99);
        assert!(connection
            .prepare("SELECT value FROM foreign_schema LIMIT 0")
            .is_ok());
    }

    #[test]
    fn wrong_registry_digest_is_denied_before_process_recording() {
        let launch = long_running_launch();
        let registry = NativeProcessLaunchRegistry::new([("0".repeat(64), launch)]);
        let mut manager = WindowsWorkloadProcessManager::new(registry);
        let session = test_session("owner-a", "app-a", "session-a");
        let request = WorkloadSubmitRequest {
            workload_id: "wrong-digest".to_owned(),
            expected_store_revision: 0,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: "0".repeat(64),
        };
        assert_eq!(
            manager.submit(&session, "bad-image", &request),
            Err(BrokerFault::Denied)
        );
        assert_eq!(
            manager.get(&session, "wrong-digest"),
            Err(BrokerFault::NotFound)
        );
    }

    #[test]
    fn natural_process_tree_exit_is_observed() {
        // Wine currently fails to signal Job Object handles after the final
        // process exits. Native Windows CI runs this assertion without this
        // environment variable; Wine runs use it to skip only this assertion.
        if std::env::var_os("OZMAOS_SKIP_WINE_JOB_EXIT_TEST").is_some() {
            eprintln!("skipping Job Object natural-exit assertion under Wine");
            return;
        }
        let launch = fixture_launch("natural_exit_child_fixture");
        let digest = digest_path(&launch.image);
        let registry = NativeProcessLaunchRegistry::new([(digest.clone(), launch)]);
        let mut manager = WindowsWorkloadProcessManager::new(registry);
        let session = test_session("owner-a", "app-a", "session-a");
        manager
            .submit(
                &session,
                "exit-submit",
                &WorkloadSubmitRequest {
                    workload_id: "exits".to_owned(),
                    expected_store_revision: 0,
                    backend: WorkloadBackend::NativeProcess,
                    artifact_digest: digest,
                },
            )
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let observed = manager.get(&session, "exits").unwrap().observed;
            if observed.phase == WorkloadObservedPhase::Stopped {
                assert_eq!(observed.failure, Some(WorkloadFailureCode::ProcessExited));
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "process exit was not observed"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    #[test]
    fn command_line_quotes_windows_arguments() {
        let line = make_command_line(
            &PathBuf::from(r"C:\Program Files\worker.exe"),
            &[
                OsString::from(r#"arg with spaces"#),
                OsString::from(r#"quote\"inside"#),
            ],
        );
        assert_eq!(
            String::from_utf16(&line[..line.len() - 1]).unwrap(),
            r#""C:\Program Files\worker.exe" "arg with spaces" "quote\\\"inside""#
        );
    }

    #[test]
    fn duplicate_registry_digests_are_denied() {
        let launch = long_running_launch();
        let duplicate = NativeProcessLaunchRegistry::new([
            ("a".repeat(64), launch.clone()),
            ("a".repeat(64), launch),
        ]);
        assert!(!duplicate.entries.contains_key(&"a".repeat(64)));
        assert!(duplicate.ambiguous_digests.contains(&"a".repeat(64)));
    }

    #[test]
    #[ignore = "launched as a contained child by process-manager tests"]
    fn launch_tree_child_fixture() {
        let system_root = std::env::var_os("SystemRoot").expect("Windows SystemRoot");
        let status = std::process::Command::new(
            PathBuf::from(system_root).join("System32").join("ping.exe"),
        )
        .args(["-n", "30", "127.0.0.1"])
        .status()
        .expect("start fixture child process");
        assert!(status.success());
    }

    #[test]
    #[ignore = "launched as a contained child by process-manager tests"]
    fn natural_exit_child_fixture() {}
}
