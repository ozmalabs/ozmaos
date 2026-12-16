//! Internal, development-only durable O1 endpoint receipt journal.
//!
//! This module deliberately knows nothing about SDK identities, grants, or
//! public wire fields. A future trusted authorizer supplies an opaque scope
//! byte string and the caller supplies the complete serialized request bytes.
//! `begin` durably records Pending before the handler may perform effects.
//! Reopened Pending records are reported as unresolved and are never executed
//! automatically.
//!
//! This is a single-writer persistence primitive, not an authorizer, handler,
//! listener, or crash-recovery policy. Callers must reconcile unresolved work
//! before recording a terminal response.

use crate::broker::{BrokerFault, StrictJson};
use crate::capability_control_authority::AuthorizedCapabilityControl;
use crate::capability_control_protocol::{
    CapabilityControlHandler, CapabilityControlRequest, CapabilityControlResponse,
    CAPABILITY_CONTROL_SCHEMA_VERSION, MAX_CAPABILITY_CONTROL_FRAME_BYTES,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Outcome recorded by the reusable endpoint receipt handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum O1ReceiptDisposition {
    Executed,
    Replayed,
    Conflict,
    Unresolved,
    Rejected,
}

/// Receipt namespace selected by the trusted, authorized request context.
/// Request JSON must never provide these bytes.
pub trait O1ReceiptScope {
    fn o1_receipt_scope(&self) -> Result<Vec<u8>, BrokerFault>;
}

impl O1ReceiptScope for AuthorizedCapabilityControl {
    fn o1_receipt_scope(&self) -> Result<Vec<u8>, BrokerFault> {
        self.receipt_scope()
    }
}

pub fn o1_receipt_scope_for_fields(fields: &[&[u8]]) -> Result<Vec<u8>, BrokerFault> {
    let mut scope = b"ozmaos.o1-authorized-context.v1\0".to_vec();
    for field in fields {
        let len = u32::try_from(field.len()).map_err(|_| BrokerFault::InvalidRequest)?;
        scope.extend_from_slice(&len.to_be_bytes());
        scope.extend_from_slice(field);
    }
    Ok(scope)
}

/// Wraps an authorized O1 handler with durable at-most-once receipt semantics.
/// The transport must authenticate and authorize the request before calling
/// this wrapper. The receipt namespace is derived per request from that
/// authorized context.
pub struct O1EndpointReceiptHandler<'a, H> {
    inner: &'a mut H,
    journal: &'a mut O1EndpointReceiptJournal,
    pub disposition: O1ReceiptDisposition,
    pub response_bytes: Option<Vec<u8>>,
}

impl<'a, H> O1EndpointReceiptHandler<'a, H> {
    pub fn new(inner: &'a mut H, journal: &'a mut O1EndpointReceiptJournal) -> Self {
        Self {
            inner,
            journal,
            disposition: O1ReceiptDisposition::Rejected,
            response_bytes: None,
        }
    }
}

impl<C, H> CapabilityControlHandler<C> for O1EndpointReceiptHandler<'_, H>
where
    C: O1ReceiptScope,
    H: CapabilityControlHandler<C>,
{
    fn handle(
        &mut self,
        context: &C,
        request: &CapabilityControlRequest,
    ) -> Result<StrictJson, BrokerFault> {
        // The caller must dispatch only after authorization. Digest the complete
        // typed envelope so a request ID cannot be reused for another action.
        let request_bytes = request.receipt_identity_bytes()?;
        let trusted_scope = context.o1_receipt_scope()?;
        match self
            .journal
            .begin(&trusted_scope, &request.request_id, &request_bytes)
        {
            Ok(O1ReceiptBegin::Execute(token)) => {
                let result = self.inner.handle(context, request);
                let response = CapabilityControlResponse {
                    schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
                    request_id: request.request_id.clone(),
                    result: result.clone(),
                };
                let response_bytes = match serialize_o1_response(&response) {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        // The inner handler may already have performed an effect.
                        // Keep Pending so recovery must reconcile instead of retrying it.
                        self.disposition = O1ReceiptDisposition::Unresolved;
                        return Err(BrokerFault::Uncertain);
                    }
                };
                match self.journal.complete(&token, &response_bytes) {
                    Ok(()) => {
                        self.disposition = O1ReceiptDisposition::Executed;
                        self.response_bytes = Some(response_bytes);
                        result
                    }
                    Err(_) => {
                        self.disposition = O1ReceiptDisposition::Unresolved;
                        Err(BrokerFault::Uncertain)
                    }
                }
            }
            Ok(O1ReceiptBegin::Replay(response_bytes)) => {
                let response: CapabilityControlResponse =
                    serde_json::from_slice(&response_bytes)
                        .map_err(|_| BrokerFault::BackendUnavailable)?;
                response
                    .validate_for(request)
                    .map_err(|_| BrokerFault::BackendUnavailable)?;
                self.disposition = O1ReceiptDisposition::Replayed;
                self.response_bytes = Some(response_bytes);
                response.result
            }
            Ok(O1ReceiptBegin::Unresolved(_)) => {
                self.disposition = O1ReceiptDisposition::Unresolved;
                Err(BrokerFault::Uncertain)
            }
            Ok(O1ReceiptBegin::Conflict) => {
                self.disposition = O1ReceiptDisposition::Conflict;
                Err(BrokerFault::Conflict)
            }
            Err(error) => {
                self.disposition = O1ReceiptDisposition::Unresolved;
                Err(match error {
                    O1ReceiptError::Full => BrokerFault::ResourceExhausted,
                    O1ReceiptError::InvalidInput => BrokerFault::InvalidRequest,
                    _ => BrokerFault::Uncertain,
                })
            }
        }
    }
}

fn serialize_o1_response(response: &CapabilityControlResponse) -> io::Result<Vec<u8>> {
    let bytes = serde_json::to_vec(response)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "serialize O1 response"))?;
    if bytes.is_empty() || bytes.len() > MAX_CAPABILITY_CONTROL_FRAME_BYTES - 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "O1 response exceeds frame limit",
        ));
    }
    Ok(bytes)
}

const FORMAT_VERSION: u32 = 1;
const MAX_SCOPE_BYTES: usize = 4096;
const MAX_REQUEST_ID_BYTES: usize = 128;
const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_RECEIPTS: usize = 8192;
const MAX_JOURNAL_BYTES: u64 = 16 * 1024 * 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub enum O1ReceiptError {
    Io(io::Error),
    Unsafe,
    Corrupt,
    Full,
    Conflict,
    InvalidInput,
    DurabilityUncertain,
}

impl std::fmt::Display for O1ReceiptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "O1 receipt journal I/O: {error}"),
            Self::Unsafe => write!(f, "O1 receipt journal path is unsafe"),
            Self::Corrupt => write!(f, "O1 receipt journal is corrupt"),
            Self::Full => write!(f, "O1 receipt journal is full"),
            Self::Conflict => write!(f, "O1 receipt request conflicts with an existing receipt"),
            Self::InvalidInput => write!(f, "invalid O1 receipt input"),
            Self::DurabilityUncertain => {
                write!(f, "O1 receipt rename completed but directory sync failed")
            }
        }
    }
}

impl std::error::Error for O1ReceiptError {}

impl From<io::Error> for O1ReceiptError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum O1ReceiptBegin {
    /// The Pending record was durably committed. The handler may now run once.
    Execute(O1ReceiptToken),
    /// A terminal serialized response was durably committed previously.
    Replay(Vec<u8>),
    /// The request is Pending. The caller must reconcile; this is never an
    /// instruction to invoke the handler again.
    Unresolved(O1ReceiptToken),
    /// The scope and request ID exist with a different full-request digest.
    Conflict,
}

/// Opaque handle returned only after a Pending record is durable, or when an
/// existing Pending record is explicitly exposed for reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct O1ReceiptToken {
    key: O1ReceiptKey,
    request_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct O1ReceiptKey {
    scope_digest: String,
    request_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum O1ReceiptState {
    Pending,
    Completed { response: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct O1ReceiptRecord {
    key: O1ReceiptKey,
    request_digest: String,
    state: O1ReceiptState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct O1ReceiptSnapshot {
    format_version: u32,
    records: Vec<O1ReceiptRecord>,
}

/// Single-writer journal. Opening an existing Pending row does not execute it.
pub struct O1EndpointReceiptJournal {
    path: PathBuf,
    records: BTreeMap<O1ReceiptKey, O1ReceiptRecord>,
    #[cfg(unix)]
    _lock: File,
}

impl O1EndpointReceiptJournal {
    /// Open or create the journal beneath an existing private directory.
    /// Unix callers get a nonblocking advisory single-writer lock.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, O1ReceiptError> {
        let path = path.as_ref().to_path_buf();
        validate_parent(&path)?;
        #[cfg(unix)]
        let lock = open_lock(&path)?;

        let records = match open_file(&path) {
            Ok(file) => {
                validate_file(&file)?;
                let metadata = file.metadata()?;
                if metadata.len() > MAX_JOURNAL_BYTES {
                    return Err(O1ReceiptError::Corrupt);
                }
                let mut bytes = Vec::with_capacity(metadata.len() as usize);
                file.take(MAX_JOURNAL_BYTES + 1).read_to_end(&mut bytes)?;
                if bytes.len() as u64 > MAX_JOURNAL_BYTES {
                    return Err(O1ReceiptError::Corrupt);
                }
                let snapshot: O1ReceiptSnapshot =
                    serde_json::from_slice(&bytes).map_err(|_| O1ReceiptError::Corrupt)?;
                validate_snapshot(snapshot)?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(error.into()),
        };

        Ok(Self {
            path,
            records,
            #[cfg(unix)]
            _lock: lock,
        })
    }

    /// Persist Pending before allowing a handler effect. `request_bytes` must
    /// be the complete serialized request envelope, not a payload fragment.
    pub fn begin(
        &mut self,
        trusted_scope: &[u8],
        request_id: &str,
        request_bytes: &[u8],
    ) -> Result<O1ReceiptBegin, O1ReceiptError> {
        validate_input(trusted_scope, request_id, request_bytes)?;
        let key = O1ReceiptKey {
            scope_digest: digest(b"ozmaos.o1-receipt-scope.v1\0", trusted_scope),
            request_id: request_id.to_owned(),
        };
        let request_digest = digest(b"ozmaos.o1-receipt-request.v1\0", request_bytes);

        if let Some(existing) = self.records.get(&key) {
            if existing.request_digest != request_digest {
                return Ok(O1ReceiptBegin::Conflict);
            }
            return Ok(match &existing.state {
                O1ReceiptState::Pending => O1ReceiptBegin::Unresolved(O1ReceiptToken {
                    key,
                    request_digest,
                }),
                O1ReceiptState::Completed { response } => O1ReceiptBegin::Replay(response.clone()),
            });
        }
        if self.records.len() >= MAX_RECEIPTS {
            return Err(O1ReceiptError::Full);
        }
        let record = O1ReceiptRecord {
            key: key.clone(),
            request_digest: request_digest.clone(),
            state: O1ReceiptState::Pending,
        };
        let mut records = self.records.clone();
        records.insert(key.clone(), record);
        self.persist(&records)?;
        self.records = records;
        Ok(O1ReceiptBegin::Execute(O1ReceiptToken {
            key,
            request_digest,
        }))
    }

    /// Persist the exact serialized terminal endpoint response. A Pending
    /// token can be completed only for its original scope/request/digest.
    /// Repeating the same completion is idempotent; changing it conflicts.
    pub fn complete(
        &mut self,
        token: &O1ReceiptToken,
        serialized_response: &[u8],
    ) -> Result<(), O1ReceiptError> {
        if serialized_response.is_empty() || serialized_response.len() > MAX_RESPONSE_BYTES {
            return Err(O1ReceiptError::InvalidInput);
        }
        let Some(existing) = self.records.get(&token.key) else {
            return Err(O1ReceiptError::Conflict);
        };
        if existing.request_digest != token.request_digest {
            return Err(O1ReceiptError::Conflict);
        }
        match &existing.state {
            O1ReceiptState::Completed { response } if response == serialized_response => {
                return Ok(())
            }
            O1ReceiptState::Completed { .. } => return Err(O1ReceiptError::Conflict),
            O1ReceiptState::Pending => {}
        }

        let mut records = self.records.clone();
        let record = records
            .get_mut(&token.key)
            .ok_or(O1ReceiptError::Conflict)?;
        record.state = O1ReceiptState::Completed {
            response: serialized_response.to_vec(),
        };
        self.persist(&records)?;
        self.records = records;
        Ok(())
    }

    pub fn pending_count(&self) -> usize {
        self.records
            .values()
            .filter(|record| matches!(record.state, O1ReceiptState::Pending))
            .count()
    }

    /// Number of retained request records. Exposed within the crate for
    /// asserting authorization ordering in development owner-loop fixtures.
    pub(crate) fn record_count(&self) -> usize {
        self.records.len()
    }

    fn persist(
        &self,
        records: &BTreeMap<O1ReceiptKey, O1ReceiptRecord>,
    ) -> Result<(), O1ReceiptError> {
        let snapshot = O1ReceiptSnapshot {
            format_version: FORMAT_VERSION,
            records: records.values().cloned().collect(),
        };
        let bytes = serde_json::to_vec(&snapshot).map_err(|_| O1ReceiptError::Corrupt)?;
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(O1ReceiptError::Full);
        }
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = parent.join(format!(
            ".o1-receipts-{}-{sequence}.tmp",
            std::process::id()
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        let result = (|| -> io::Result<()> {
            let mut file = options.open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, &self.path)?;
            Ok(())
        })();
        if let Err(error) = result {
            let _ = fs::remove_file(&temporary);
            return Err(error.into());
        }
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| O1ReceiptError::DurabilityUncertain)
    }
}

fn validate_input(scope: &[u8], request_id: &str, request: &[u8]) -> Result<(), O1ReceiptError> {
    if scope.is_empty()
        || scope.len() > MAX_SCOPE_BYTES
        || request_id.is_empty()
        || request_id.len() > MAX_REQUEST_ID_BYTES
        || !request_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        || request.is_empty()
        || request.len() > MAX_REQUEST_BYTES
    {
        return Err(O1ReceiptError::InvalidInput);
    }
    Ok(())
}

fn digest(domain: &[u8], bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn validate_snapshot(
    snapshot: O1ReceiptSnapshot,
) -> Result<BTreeMap<O1ReceiptKey, O1ReceiptRecord>, O1ReceiptError> {
    if snapshot.format_version != FORMAT_VERSION || snapshot.records.len() > MAX_RECEIPTS {
        return Err(O1ReceiptError::Corrupt);
    }
    let mut records = BTreeMap::new();
    for record in snapshot.records {
        if record.key.scope_digest.len() != 64
            || !record
                .key
                .scope_digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || record.request_digest.len() != 64
            || !record
                .request_digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || record.key.request_id.is_empty()
            || record.key.request_id.len() > MAX_REQUEST_ID_BYTES
            || !record
                .key
                .request_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        {
            return Err(O1ReceiptError::Corrupt);
        }
        if let O1ReceiptState::Completed { response } = &record.state {
            if response.is_empty() || response.len() > MAX_RESPONSE_BYTES {
                return Err(O1ReceiptError::Corrupt);
            }
        }
        let key = record.key.clone();
        if records.insert(key, record).is_some() {
            return Err(O1ReceiptError::Corrupt);
        }
    }
    Ok(records)
}

fn validate_parent(path: &Path) -> Result<(), O1ReceiptError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let metadata = fs::symlink_metadata(parent)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(O1ReceiptError::Unsafe);
    }
    #[cfg(unix)]
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
        return Err(O1ReceiptError::Unsafe);
    }
    Ok(())
}

fn open_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    options.open(path)
}

#[cfg(unix)]
fn validate_file(file: &File) -> Result<(), O1ReceiptError> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(O1ReceiptError::Unsafe);
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_file(_file: &File) -> Result<(), O1ReceiptError> {
    Ok(())
}

#[cfg(unix)]
fn open_lock(path: &Path) -> Result<File, O1ReceiptError> {
    let mut lock_path = path.as_os_str().to_os_string();
    lock_path.push(".lock");
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options.open(lock_path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(O1ReceiptError::Unsafe);
    }
    // SAFETY: `file` owns the descriptor and flock takes no pointers.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(O1ReceiptError::Io(io::Error::last_os_error()));
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability_control_protocol::{
        CapabilityControlOperation, CapabilityDispatchTarget,
    };
    use std::cell::Cell;
    use std::sync::atomic::AtomicU64;

    static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    impl O1ReceiptScope for () {
        fn o1_receipt_scope(&self) -> Result<Vec<u8>, BrokerFault> {
            Ok(b"receipt-test-scope".to_vec())
        }
    }

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "ozmad-o1-receipts-{}-{}",
                std::process::id(),
                TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            }
            Self(path)
        }

        fn journal_path(&self) -> PathBuf {
            self.0.join("receipts.json")
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct CountingHandler(Cell<usize>);

    impl CapabilityControlHandler<()> for CountingHandler {
        fn handle(
            &mut self,
            _context: &(),
            request: &CapabilityControlRequest,
        ) -> Result<StrictJson, BrokerFault> {
            self.0.set(self.0.get() + 1);
            Ok(StrictJson(
                serde_json::json!({ "request_id": request.request_id }),
            ))
        }
    }

    struct OversizedResponseHandler;

    impl CapabilityControlHandler<()> for OversizedResponseHandler {
        fn handle(
            &mut self,
            _context: &(),
            _request: &CapabilityControlRequest,
        ) -> Result<StrictJson, BrokerFault> {
            Ok(StrictJson(serde_json::json!({
                "large": "x".repeat(MAX_CAPABILITY_CONTROL_FRAME_BYTES)
            })))
        }
    }

    fn control_request(request_id: &str, dispatch_id: &str) -> CapabilityControlRequest {
        CapabilityControlRequest {
            context: crate::capability_control_protocol::CapabilityControlContext {
                ozmad_control_authorization:
                    crate::capability_control_protocol::OzmadControlAuthorizationContext::test_context(),
            },
            schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
            request_id: request_id.into(),
            operation: CapabilityControlOperation::Start,
            payload: CapabilityDispatchTarget {
                dispatch_id: dispatch_id.into(),
            },
        }
    }

    #[test]
    fn endpoint_handler_executes_once_and_replays_exact_terminal_bytes() {
        let directory = TestDir::new();
        let path = directory.journal_path();
        let request = control_request("req-handler", "dispatch-a");
        let mut inner = CountingHandler(Cell::new(0));
        let first_bytes = {
            let mut journal = O1EndpointReceiptJournal::open(&path).unwrap();
            let mut handler = O1EndpointReceiptHandler::new(&mut inner, &mut journal);
            assert!(handler.handle(&(), &request).is_ok());
            assert_eq!(handler.disposition, O1ReceiptDisposition::Executed);
            handler.response_bytes.clone().unwrap()
        };
        assert_eq!(inner.0.get(), 1);

        let mut journal = O1EndpointReceiptJournal::open(path).unwrap();
        let mut handler = O1EndpointReceiptHandler::new(&mut inner, &mut journal);
        assert!(handler.handle(&(), &request).is_ok());
        assert_eq!(handler.disposition, O1ReceiptDisposition::Replayed);
        assert_eq!(
            handler.response_bytes.as_deref(),
            Some(first_bytes.as_slice())
        );
        assert_eq!(inner.0.get(), 1);
    }

    #[test]
    fn endpoint_handler_conflicts_and_reopened_pending_never_execute() {
        let directory = TestDir::new();
        let path = directory.journal_path();
        let request = control_request("req-handler", "dispatch-a");
        let changed = control_request("req-handler", "dispatch-b");
        let mut inner = CountingHandler(Cell::new(0));
        {
            let mut journal = O1EndpointReceiptJournal::open(&path).unwrap();
            let mut handler = O1EndpointReceiptHandler::new(&mut inner, &mut journal);
            assert!(handler.handle(&(), &request).is_ok());
        }
        let mut journal = O1EndpointReceiptJournal::open(path).unwrap();
        let mut handler = O1EndpointReceiptHandler::new(&mut inner, &mut journal);
        assert_eq!(handler.handle(&(), &changed), Err(BrokerFault::Conflict));
        assert_eq!(handler.disposition, O1ReceiptDisposition::Conflict);
        drop(handler);
        assert_eq!(inner.0.get(), 1);

        let pending_request = control_request("req-pending-handler", "dispatch-a");
        let pending_bytes = pending_request.receipt_identity_bytes().unwrap();
        let test_scope = ().o1_receipt_scope().unwrap();
        let O1ReceiptBegin::Execute(_) = journal
            .begin(&test_scope, &pending_request.request_id, &pending_bytes)
            .unwrap()
        else {
            panic!("new request must enter Pending")
        };
        drop(journal);
        let mut journal = O1EndpointReceiptJournal::open(directory.journal_path()).unwrap();
        let mut handler = O1EndpointReceiptHandler::new(&mut inner, &mut journal);
        assert_eq!(
            handler.handle(&(), &pending_request),
            Err(BrokerFault::Uncertain)
        );
        assert_eq!(handler.disposition, O1ReceiptDisposition::Unresolved);
        assert_eq!(inner.0.get(), 1);
    }

    #[test]
    fn endpoint_handler_keeps_pending_when_response_cannot_be_serialized() {
        let directory = TestDir::new();
        let mut journal = O1EndpointReceiptJournal::open(directory.journal_path()).unwrap();
        let mut inner = OversizedResponseHandler;
        let mut handler = O1EndpointReceiptHandler::new(&mut inner, &mut journal);
        let request = control_request("req-oversized", "dispatch-a");

        assert_eq!(handler.handle(&(), &request), Err(BrokerFault::Uncertain));
        assert_eq!(handler.disposition, O1ReceiptDisposition::Unresolved);
        assert_eq!(handler.journal.pending_count(), 1);
    }

    #[test]
    fn exact_terminal_response_replays_after_reopen() {
        let directory = TestDir::new();
        let path = directory.journal_path();
        let token = {
            let mut journal = O1EndpointReceiptJournal::open(&path).unwrap();
            let O1ReceiptBegin::Execute(token) = journal
                .begin(b"opaque-trusted-scope", "req-1", br#"{"full":true}"#)
                .unwrap()
            else {
                panic!("first request must be eligible to execute")
            };
            journal
                .complete(&token, br#"{"result":"committed"}"#)
                .unwrap();
            token
        };
        let _ = token;

        let mut reopened = O1EndpointReceiptJournal::open(path).unwrap();
        assert_eq!(
            reopened
                .begin(b"opaque-trusted-scope", "req-1", br#"{"full":true}"#)
                .unwrap(),
            O1ReceiptBegin::Replay(br#"{"result":"committed"}"#.to_vec())
        );
        assert_eq!(reopened.pending_count(), 0);
    }

    #[test]
    fn changed_request_digest_conflicts_without_replacing_receipt() {
        let directory = TestDir::new();
        let mut journal = O1EndpointReceiptJournal::open(directory.journal_path()).unwrap();
        let O1ReceiptBegin::Execute(token) = journal
            .begin(b"scope-A", "same-id", br#"{"op":"start","dispatch":"a"}"#)
            .unwrap()
        else {
            panic!("first request must be eligible to execute")
        };
        assert_eq!(
            journal
                .begin(b"scope-A", "same-id", br#"{"op":"start","dispatch":"b"}"#)
                .unwrap(),
            O1ReceiptBegin::Conflict
        );
        journal.complete(&token, br#"{"result":"ok"}"#).unwrap();
        assert_eq!(
            journal
                .begin(b"scope-A", "same-id", br#"{"op":"start","dispatch":"b"}"#)
                .unwrap(),
            O1ReceiptBegin::Conflict
        );
    }

    #[test]
    fn reopened_pending_is_unresolved_and_never_execute() {
        let directory = TestDir::new();
        let path = directory.journal_path();
        {
            let mut journal = O1EndpointReceiptJournal::open(&path).unwrap();
            assert!(matches!(
                journal.begin(b"scope", "req-pending", br#"{"op":"start"}"#),
                Ok(O1ReceiptBegin::Execute(_))
            ));
        }
        let mut reopened = O1EndpointReceiptJournal::open(path).unwrap();
        assert!(matches!(
            reopened.begin(b"scope", "req-pending", br#"{"op":"start"}"#),
            Ok(O1ReceiptBegin::Unresolved(_))
        ));
        assert_eq!(reopened.pending_count(), 1);
    }

    #[test]
    fn same_request_id_in_another_opaque_scope_is_independent() {
        let directory = TestDir::new();
        let mut journal = O1EndpointReceiptJournal::open(directory.journal_path()).unwrap();
        assert!(matches!(
            journal.begin(b"scope-A", "req", br#"{"op":"observe"}"#),
            Ok(O1ReceiptBegin::Execute(_))
        ));
        assert!(matches!(
            journal.begin(b"scope-B", "req", br#"{"op":"observe"}"#),
            Ok(O1ReceiptBegin::Execute(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn second_writer_for_same_journal_fails_closed() {
        let directory = TestDir::new();
        let path = directory.journal_path();
        let _first = O1EndpointReceiptJournal::open(&path).unwrap();

        assert!(O1EndpointReceiptJournal::open(path).is_err());
    }

    #[test]
    fn reconciler_can_complete_reopened_pending_then_retry_replays() {
        let directory = TestDir::new();
        let path = directory.journal_path();
        {
            let mut journal = O1EndpointReceiptJournal::open(&path).unwrap();
            assert!(matches!(
                journal.begin(b"scope", "req-reconcile", br#"{"op":"stop"}"#),
                Ok(O1ReceiptBegin::Execute(_))
            ));
        }

        let response = br#"{"result":"reconciled_stopped"}"#;
        let mut reopened = O1EndpointReceiptJournal::open(&path).unwrap();
        let O1ReceiptBegin::Unresolved(token) = reopened
            .begin(b"scope", "req-reconcile", br#"{"op":"stop"}"#)
            .unwrap()
        else {
            panic!("reopened Pending work must remain unresolved")
        };

        // The caller has reconciled the external operation before committing
        // this terminal result; the journal itself makes no such claim.
        reopened.complete(&token, response).unwrap();
        assert_eq!(
            reopened
                .begin(b"scope", "req-reconcile", br#"{"op":"stop"}"#)
                .unwrap(),
            O1ReceiptBegin::Replay(response.to_vec())
        );
        assert_eq!(reopened.pending_count(), 0);
    }
}
