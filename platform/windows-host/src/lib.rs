#![cfg(target_os = "windows")]
//! Windows named-pipe peer identity and app-session authority boundary.
//!
//! This crate gathers OS identity from an already-connected pipe and delegates
//! app/catalog authorization to an injected authority. It never derives an app
//! identity from a PID, executable path, or user SID by itself. The default
//! authority denies every session. A one-shot accept primitive and a bounded
//! authorized-frame codec/dispatcher and a one-shot deadline-bounded exchange
//! are provided; the signed-catalog authority is an explicitly injected
//! development seam, not a production policy or settings backend.

#[cfg(all(feature = "scm-test-failpoints", not(debug_assertions)))]
compile_error!("scm-test-failpoints is restricted to debug SCM integration builds");

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use ozmaos_broker_contracts::{
    AuthorizedRequestContext, BrokerRequest, Operation, RequestHandler, StrictJson,
    PROTOCOL_VERSION,
};
mod service_control;
mod window_station;
mod windows_logs;
mod workload_process;
use ozmaos_core_runtime_services::status_broker::SimulatedStatusProvider;
use ozmaos_core_runtime_services::{
    CoreRuntimeServices, CoreStatusReadPolicy, CoreWorkloadGetHandler, CoreWorkloadStopHandler,
    CoreWorkloadSubmitHandler, FileEntry, FileEntryChange, FileEntryChangeKind,
    FileEntryCreateRequest, FileEntryFeedCursor, FileEntryFeedPage, FileEntryMoveRequest,
    FileEntryMutationProvider, FileEntryReadProvider, FileEntrySnapshotCursor,
    FileEntrySnapshotPage, HealthSnapshot, ItemCommittedFeedEntry, ItemCommittedFeedPage,
    ItemCommittedFeedProvider, ItemPutOutcome, ItemPutReceipt, ItemStoreProvider, StatusSnapshot,
    StoredItem, WorkloadBackend, WorkloadCapability, WorkloadDesiredPhase, WorkloadGetDesired,
    WorkloadGetObserved, WorkloadGetProvider, WorkloadGetRequest, WorkloadGetResponse,
    WorkloadMutationResponse, WorkloadObservedPhase, WorkloadRequirements, WorkloadStopProvider,
    WorkloadStopRequest, WorkloadSubmitProvider, WorkloadSubmitRequest, MAX_FILE_ENTRY_PAGE,
};
use ozmaos_core_settings_broker::{
    CoreSettingsHandler, SettingValue, SettingsBinding, SettingsProvider, SettingsPut,
    SettingsReceipt,
};
use ozmaos_session_contracts::AppSessionContext;
use rusqlite::limits::Limit as SqliteLimit;
use rusqlite::{params, Connection, ErrorCode, OptionalExtension, TransactionBehavior};
use serde::{de, Deserialize, Deserializer, Serialize};
use serde_json::{Map, Number, Value};
pub use service_control::{
    install_service, remove_service, run_service, run_service_with_observer, start_service,
    start_service_dispatcher, stop_service, stop_service_with_observer, validate_service_info,
    ServiceControlError, ServiceStopReason, ServiceStopToken, ServiceTimeouts,
    WindowsServiceRuntime,
};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
#[cfg(test)]
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
pub use windows_logs::{
    MemoryWindowsLogBackend, SqliteWindowsLogBackend, UnavailableWindowsLogBackend,
    WindowsLogBackend, WindowsLogLimits,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_BROKEN_PIPE, ERROR_INVALID_PARAMETER,
    ERROR_IO_PENDING, ERROR_OPERATION_ABORTED, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED,
    HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
#[cfg(test)]
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    SetNamedSecurityInfoW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    AclSizeInformation, CopySid, GetAce, GetAclInformation, GetLengthSid,
    GetSecurityDescriptorDacl, GetTokenInformation, IsValidAcl, IsValidSecurityDescriptor,
    IsValidSid, RevertToSelf, TokenUser, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL_SIZE_INFORMATION,
    INHERIT_ONLY_ACE, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER,
};
#[cfg(test)]
use windows_sys::Win32::Storage::FileSystem::{
    CreateSymbolicLinkW, SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE, SYMBOLIC_LINK_FLAG_DIRECTORY,
};
use windows_sys::Win32::Storage::FileSystem::{
    ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
    SYNCHRONIZE,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    ImpersonateNamedPipeClient, PeekNamedPipe, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetCurrentThread, GetProcessTimes, OpenProcess,
    OpenProcessToken, OpenThreadToken, QueryFullProcessImageNameW, SetEvent, WaitForSingleObject,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
pub use workload_process::{
    provision_trusted_launch_root, NativeProcessLaunch, NativeProcessLaunchRegistry,
    RestrictedWorkloadLaunchToken, TrustedLaunchRoot, WindowsJobResourceLimits,
    WindowsWorkloadProcessManager,
};

/// Retain a synchronization-only Job Object handle until the service signals
/// its private keeper release event. The service launcher is responsible for
/// duplicating these handles into this restricted helper process.
pub fn wait_for_job_keeper_release(
    job_handle_value: usize,
    release_event_value: usize,
    ready_event_value: usize,
) -> io::Result<()> {
    if job_handle_value == 0
        || release_event_value == 0
        || ready_event_value == 0
        || job_handle_value == release_event_value
        || job_handle_value == ready_event_value
        || release_event_value == ready_event_value
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "job keeper handles must be nonzero and pairwise distinct",
        ));
    }
    let job = job_handle_value as HANDLE;
    let release_event = release_event_value as HANDLE;
    let ready_event = ready_event_value as HANDLE;
    // Validate the job handle is waitable and signal readiness only after this
    // helper owns it. The Job Object may already be empty, or still active.
    let job_wait = unsafe { WaitForSingleObject(job, 0) };
    let result = if job_wait == WAIT_OBJECT_0 || job_wait == WAIT_TIMEOUT {
        if unsafe { SetEvent(ready_event) } != 0 {
            let wait = unsafe { WaitForSingleObject(release_event, u32::MAX) };
            if wait == WAIT_OBJECT_0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        } else {
            Err(io::Error::last_os_error())
        }
    } else {
        Err(io::Error::last_os_error())
    };
    unsafe {
        CloseHandle(ready_event);
        CloseHandle(release_event);
        CloseHandle(job);
    }
    result
}

const MAX_TOKEN_INFORMATION_BYTES: usize = 64 * 1024;
const MAX_SID_BYTES: usize = 68;
const MAX_ACL_ACE_COUNT: u32 = 4096;
const FILE_ADD_SUBDIRECTORY: u32 = 0x0000_0004;
const WRITE_ACCESS_MASK: u32 = 0x4000_0000
    | 0x1000_0000
    | 0x0000_0002
    | 0x0000_0004
    | 0x0000_0010
    | 0x0000_0100
    | 0x0000_0040
    | 0x0001_0000
    | 0x0004_0000
    | 0x0008_0000;

#[cfg(test)]
fn log_settings_acl_rejection(detail: impl std::fmt::Display) {
    if std::env::var_os("OZMAOS_WINDOWS_ACL_DIAGNOSTICS").is_some() {
        eprintln!("settings ACL rejection detail: {detail}");
    }
}

fn is_non_destructive_child_create(write_mask: u32, is_directory: bool) -> bool {
    is_directory && write_mask == FILE_ADD_SUBDIRECTORY
}
const MAX_IMAGE_PATH_UNITS: usize = 32_768;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const MAX_BROKER_FRAME_BYTES: usize = 64 * 1024;
const BROKER_PROTOCOL_VERSION: u16 = 1;
const DEFAULT_PIPE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_PIPE_TIMEOUT: Duration = Duration::from_secs(30);
const LISTENER_ACCEPT_POLL: Duration = Duration::from_millis(250);

/// OS facts for the process connected to a Windows named pipe.
///
/// These fields are evidence for an injected launch/catalog authority, not an
/// app identity. In particular, a PID or path alone never authorizes a
/// session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsPeerIdentity {
    pub process_id: u32,
    /// Process creation FILETIME as an unsigned 64-bit 100 ns count.
    pub process_created_filetime: u64,
    /// Exact binary SID bytes returned by the impersonated pipe client token.
    pub token_user_sid: Vec<u8>,
    /// OS-reported full executable path. This is not a verified artifact digest.
    pub executable_path: OsString,
}

/// Session context and broker grants minted by the verified host authority.
///
/// `allowed_operations` contains stable broker operation numbers. The Core
/// adapter must map these through its canonical `Operation` enum before
/// constructing a listener authorizer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedWindowsSession {
    pub context: AppSessionContext,
    pub granted_capabilities: BTreeSet<String>,
    pub allowed_operations: BTreeSet<u32>,
    // Catalog-scoped launch rights. Empty means that the session cannot
    // submit native workloads, even if the host registry contains entries.
    allowed_workload_artifact_digests: BTreeSet<String>,
    // Present only for a session minted from a connected pipe after the
    // configured authority accepted the exact process identity. Keeping this
    // private prevents callers from attaching a caller-chosen PID binding.
    validated_peer: Option<WindowsPeerIdentity>,
}

impl AuthorizedWindowsSession {
    /// Construct an unbound session candidate for an implementation of
    /// `VerifiedCatalogSessionAuthority`. The pipe boundary attaches its
    /// captured peer identity only after that authority accepts the peer.
    /// Process-observation providers must fail closed while this binding is
    /// absent.
    pub fn new(
        context: AppSessionContext,
        granted_capabilities: BTreeSet<String>,
        allowed_operations: BTreeSet<u32>,
    ) -> Result<Self, HostBoundaryError> {
        let session = Self {
            context,
            granted_capabilities,
            allowed_operations,
            allowed_workload_artifact_digests: BTreeSet::new(),
            validated_peer: None,
        };
        session.validate()?;
        Ok(session)
    }

    /// Add host-authorized artifact digests to an unbound session candidate.
    /// Authorities must call this only with policy derived from a trusted
    /// catalog; pipe requests cannot supply this set.
    pub fn with_allowed_workload_artifact_digests(
        mut self,
        digests: impl IntoIterator<Item = String>,
    ) -> Result<Self, HostBoundaryError> {
        let digests: BTreeSet<_> = digests.into_iter().collect();
        if digests.iter().any(|digest| !is_valid_sha256_digest(digest)) {
            return Err(HostBoundaryError::AuthorityRejected);
        }
        self.allowed_workload_artifact_digests = digests;
        self.validate()?;
        Ok(self)
    }

    fn validate(&self) -> Result<(), HostBoundaryError> {
        self.context
            .validate_contract()
            .map_err(|_| HostBoundaryError::AuthorityRejected)?;
        if self.allowed_operations.is_empty()
            || self.allowed_operations.contains(&0)
            || self
                .granted_capabilities
                .iter()
                .any(|capability| capability.is_empty() || capability.len() > 256)
        {
            return Err(HostBoundaryError::AuthorityRejected);
        }
        if self.validated_peer.as_ref().is_some_and(|peer| {
            peer.process_id == 0
                || peer.process_created_filetime == 0
                || peer.token_user_sid.is_empty()
                || peer.executable_path.is_empty()
        }) {
            return Err(HostBoundaryError::AuthorityRejected);
        }
        Ok(())
    }

    /// OS identity captured from the connected pipe and attached only after
    /// `VerifiedCatalogSessionAuthority` accepts that identity.
    pub fn authenticated_peer(&self) -> Option<&WindowsPeerIdentity> {
        self.validated_peer.as_ref()
    }
}

/// Injectable verifier that binds OS peer evidence to a verified app catalog,
/// live launch record, session scope, capabilities, and allowed operations.
///
/// An implementation is trusted security policy. It must reject absent,
/// stale, ambiguous, or unverifiable catalog/session records.
pub trait VerifiedCatalogSessionAuthority: Send + Sync {
    fn authorize(
        &self,
        peer: &WindowsPeerIdentity,
    ) -> Result<AuthorizedWindowsSession, AuthorityDenied>;
}

/// Authority that always rejects. It is used by default and by any host that
/// has not yet installed its verified catalog/session implementation.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableCatalogSessionAuthority;

impl VerifiedCatalogSessionAuthority for UnavailableCatalogSessionAuthority {
    fn authorize(
        &self,
        _peer: &WindowsPeerIdentity,
    ) -> Result<AuthorizedWindowsSession, AuthorityDenied> {
        Err(AuthorityDenied)
    }
}

const MAX_SIGNED_CATALOG_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCatalogPayload {
    pub revision: String,
    pub entries: Vec<SignedCatalogEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCatalogEntry {
    pub process_id: u32,
    pub process_created_filetime: u64,
    pub token_user_sid_hex: String,
    pub executable_path: String,
    pub context: AppSessionContext,
    pub granted_capabilities: Vec<String>,
    pub allowed_operations: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_workload_artifact_digests: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedCatalogEnvelope {
    format: u32,
    payload: SignedCatalogPayload,
    signature_hex: String,
}

/// Host-selected catalog authority for development and host integration.
/// The catalog signature covers the canonical serde representation of its
/// payload; peer facts must match an entry exactly before a session is minted.
/// The caller must protect the catalog path and verifying key. No instance is
/// created by default, so an unconfigured host still denies.
pub struct SignedCatalogSessionAuthority {
    payload: SignedCatalogPayload,
    verifying_key: VerifyingKey,
    log_backend_available: bool,
}

impl SignedCatalogSessionAuthority {
    pub fn from_signed_file(
        path: impl AsRef<Path>,
        verifying_key: VerifyingKey,
    ) -> Result<Self, AuthorityDenied> {
        let path = path.as_ref();
        let metadata = std::fs::symlink_metadata(path).map_err(|_| AuthorityDenied)?;
        if !metadata.is_file() || metadata.len() > MAX_SIGNED_CATALOG_BYTES {
            return Err(AuthorityDenied);
        }
        let file = File::open(path).map_err(|_| AuthorityDenied)?;
        let mut bytes = Vec::new();
        file.take(MAX_SIGNED_CATALOG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| AuthorityDenied)?;
        if bytes.len() as u64 > MAX_SIGNED_CATALOG_BYTES {
            return Err(AuthorityDenied);
        }
        let envelope: SignedCatalogEnvelope =
            serde_json::from_slice(&bytes).map_err(|_| AuthorityDenied)?;
        if envelope.format != 1 || envelope.payload.revision.is_empty() {
            return Err(AuthorityDenied);
        }
        let signature_bytes = decode_hex(&envelope.signature_hex).ok_or(AuthorityDenied)?;
        let signature = Signature::from_slice(&signature_bytes).map_err(|_| AuthorityDenied)?;
        let signed_bytes = serde_json::to_vec(&envelope.payload).map_err(|_| AuthorityDenied)?;
        verifying_key
            .verify(&signed_bytes, &signature)
            .map_err(|_| AuthorityDenied)?;
        if envelope.payload.entries.is_empty()
            || envelope.payload.entries.len() > 4096
            || envelope.payload.entries.iter().any(|entry| {
                entry.context.validate_contract().is_err()
                    || entry.token_user_sid_hex.is_empty()
                    || entry.token_user_sid_hex.len() % 2 != 0
                    || decode_hex(&entry.token_user_sid_hex).is_none()
                    || entry.executable_path.is_empty()
                    || entry.allowed_operations.is_empty()
                    || entry.allowed_operations.contains(&0)
                    || entry
                        .allowed_workload_artifact_digests
                        .iter()
                        .any(|digest| !is_valid_sha256_digest(digest))
                    || entry
                        .allowed_workload_artifact_digests
                        .iter()
                        .collect::<BTreeSet<_>>()
                        .len()
                        != entry.allowed_workload_artifact_digests.len()
            })
        {
            return Err(AuthorityDenied);
        }
        Ok(Self {
            payload: envelope.payload,
            verifying_key,
            log_backend_available: false,
        })
    }

    /// Enable log grants only after the service has selected and installed a
    /// host-owned log backend. Strict service composition leaves this disabled.
    pub fn with_log_backend_available(mut self, available: bool) -> Self {
        self.log_backend_available = available;
        self
    }

    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }
}

impl VerifiedCatalogSessionAuthority for SignedCatalogSessionAuthority {
    fn authorize(
        &self,
        peer: &WindowsPeerIdentity,
    ) -> Result<AuthorizedWindowsSession, AuthorityDenied> {
        let sid = hex_encode(&peer.token_user_sid);
        let mut matching_entries = self.payload.entries.iter().filter(|entry| {
            entry.process_id == peer.process_id
                && entry.process_created_filetime == peer.process_created_filetime
                && entry.token_user_sid_hex.eq_ignore_ascii_case(&sid)
                && peer.executable_path == OsStr::new(&entry.executable_path)
        });
        let entry = matching_entries.next().ok_or(AuthorityDenied)?;
        if matching_entries.next().is_some() {
            return Err(AuthorityDenied);
        }
        let log_append_capability = entry
            .granted_capabilities
            .iter()
            .any(|capability| capability == windows_logs::LOG_APPEND_CAPABILITY);
        let log_read_capability = entry
            .granted_capabilities
            .iter()
            .any(|capability| capability == windows_logs::LOG_READ_CAPABILITY);
        let log_append_operation = entry
            .allowed_operations
            .iter()
            .any(|operation| matches!(*operation, 20 | 44 | 45));
        let log_read_operation = entry
            .allowed_operations
            .iter()
            .any(|operation| matches!(operation, 21 | 22));
        let has_log_grants = log_append_capability
            || log_read_capability
            || log_append_operation
            || log_read_operation;
        if log_append_capability != log_append_operation
            || log_read_capability != log_read_operation
            || (has_log_grants
                && self.log_backend_available
                && entry.context.session_log_limits.is_none())
        {
            return Err(AuthorityDenied);
        }
        let mut context = entry.context.clone();
        if !self.log_backend_available {
            context.session_log_limits = None;
        }
        let mut allowed_operations = entry
            .allowed_operations
            .iter()
            .filter(|operation| {
                self.log_backend_available || !matches!(operation, 20..=22 | 44..=45)
            })
            .copied()
            .collect::<BTreeSet<_>>();
        // Existing signed catalogs grant append as operation 20. When the
        // durable provider is enabled, that grant also authorizes the new
        // sequence-checked append and head routes. Add them to the session's
        // pipe-level operation set as well as the Core bridge grant set.
        if self.log_backend_available
            && entry.allowed_operations.contains(&20)
            && log_append_capability
        {
            allowed_operations.extend([44, 45]);
        }
        let session = AuthorizedWindowsSession {
            context,
            granted_capabilities: entry
                .granted_capabilities
                .iter()
                .filter(|capability| {
                    self.log_backend_available
                        || !matches!(
                            capability.as_str(),
                            windows_logs::LOG_APPEND_CAPABILITY | windows_logs::LOG_READ_CAPABILITY
                        )
                })
                .cloned()
                .collect(),
            allowed_operations,
            allowed_workload_artifact_digests: entry
                .allowed_workload_artifact_digests
                .iter()
                .cloned()
                .collect(),
            validated_peer: None,
        };
        session.validate().map_err(|_| AuthorityDenied)?;
        Ok(session)
    }
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        return None;
    }
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).ok())
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn is_valid_sha256_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityDenied;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostBoundaryError {
    InvalidPipeName,
    InvalidPipeTimeout,
    InvalidServiceSecurityDescriptor,
    PipeCreationFailed,
    PipeConnectFailed,
    PipeTimeout,
    PipeConnectTimeout,
    PipeInitialFrameTimeout,
    PipeAuthorizationTimeout,
    InvalidPipeHandle,
    PeerPidUnavailable,
    PeerProcessUnavailable,
    PeerProcessExited,
    PeerIdentityUnavailable,
    ImpersonationUnavailable,
    InvalidInitialFrameByte,
    AuthorityRejected,
}

/// Validated caller-selected absolute security descriptor for one pipe
/// creation. The descriptor and its ACL storage must remain valid and
/// unchanged through the `CreateNamedPipeW` call.
pub struct ServicePipeSecurity<'a> {
    descriptor: &'a mut SECURITY_DESCRIPTOR,
}

impl<'a> ServicePipeSecurity<'a> {
    /// Validate an explicit DACL from service policy. Because restricted
    /// workloads carry a per-service SID under Ozma's private workload SID
    /// authority and a standard restricted SID, this rejects both SID classes
    /// in addition to non-basic ACE forms.
    ///
    /// # Safety
    /// `descriptor` and any pointers it contains must refer to valid writable
    /// security descriptor/ACL storage for `'a`; the caller must not mutate or
    /// free that storage while this wrapper is live. The DACL must be the
    /// service's intentionally selected policy.
    pub unsafe fn from_raw_descriptor(
        descriptor: &'a mut SECURITY_DESCRIPTOR,
    ) -> Result<Self, HostBoundaryError> {
        if unsafe { IsValidSecurityDescriptor((descriptor as *mut SECURITY_DESCRIPTOR).cast()) }
            == 0
        {
            return Err(HostBoundaryError::InvalidServiceSecurityDescriptor);
        }
        let mut present = 0;
        let mut dacl = null_mut();
        let mut defaulted = 0;
        if unsafe {
            GetSecurityDescriptorDacl(
                (descriptor as *mut SECURITY_DESCRIPTOR).cast(),
                &mut present,
                &mut dacl,
                &mut defaulted,
            )
        } == 0
            || present == 0
            || dacl.is_null()
            || unsafe { IsValidAcl(dacl) } == 0
        {
            return Err(HostBoundaryError::InvalidServiceSecurityDescriptor);
        }
        if pipe_dacl_grants_restricted_workload_sid(dacl)? {
            return Err(HostBoundaryError::InvalidServiceSecurityDescriptor);
        }
        Ok(Self { descriptor })
    }
}

/// Workload tokens may carry BUILTIN\Users or S-1-5-12 as system-file
/// restriction SIDs and a per-service SID under Ozma's private authority.
/// Never grant any of these SID classes access to the service pipe.
fn pipe_dacl_grants_restricted_workload_sid(
    dacl: *mut windows_sys::Win32::Security::ACL,
) -> Result<bool, HostBoundaryError> {
    let mut information = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    if unsafe {
        GetAclInformation(
            dacl,
            (&mut information as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
        || information.AceCount > MAX_ACL_ACE_COUNT
    {
        return Err(HostBoundaryError::InvalidServiceSecurityDescriptor);
    }
    for index in 0..information.AceCount {
        let mut raw_ace = null_mut();
        if unsafe { GetAce(dacl, index, &mut raw_ace) } == 0 || raw_ace.is_null() {
            return Err(HostBoundaryError::InvalidServiceSecurityDescriptor);
        }
        let header = unsafe { &*raw_ace.cast::<ACE_HEADER>() };
        match header.AceType {
            0 => {
                let sid_offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
                let ace_size = usize::from(header.AceSize);
                if ace_size < sid_offset + 8 {
                    return Err(HostBoundaryError::InvalidServiceSecurityDescriptor);
                }
                let ace = unsafe { &*raw_ace.cast::<ACCESS_ALLOWED_ACE>() };
                let sid = (&ace.SidStart as *const u32)
                    .cast_mut()
                    .cast::<core::ffi::c_void>();
                if unsafe { IsValidSid(sid) } == 0 {
                    return Err(HostBoundaryError::InvalidServiceSecurityDescriptor);
                }
                let sid_len = unsafe { GetLengthSid(sid) } as usize;
                if sid_len > ace_size - sid_offset {
                    return Err(HostBoundaryError::InvalidServiceSecurityDescriptor);
                }
                let sid_bytes = unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), sid_len) };
                const BUILTIN_USERS_SID: [u8; 16] =
                    [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 33, 2, 0, 0];
                const RESTRICTED_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0];
                if sid_bytes == BUILTIN_USERS_SID
                    || sid_bytes == RESTRICTED_SID
                    || sid_bytes.get(2..8)
                        == Some(workload_process::OZMA_WORKLOAD_SID_AUTHORITY.as_slice())
                {
                    return Ok(true);
                }
            }
            1 => {} // ACCESS_DENIED_ACE_TYPE cannot grant pipe access.
            // Object, callback, audit, and unknown ACE forms make this
            // security boundary harder to evaluate; service pipes use only
            // explicit basic allow/deny ACEs.
            _ => return Err(HostBoundaryError::InvalidServiceSecurityDescriptor),
        }
    }
    Ok(false)
}

#[cfg(test)]
mod restricted_workload_pipe_acl_tests {
    use super::*;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };

    #[test]
    fn service_pipe_rejects_ozma_workload_sid_allow_ace() {
        // Start with a Wine-compatible SID string and replace the ACE SID
        // bytes with a valid SID under Ozma's private identifier authority.
        let sddl: Vec<u16> = "D:P(A;;GRGW;;;BU)".encode_utf16().chain(Some(0)).collect();
        let mut raw_descriptor = null_mut();
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut raw_descriptor,
                    null_mut(),
                )
            },
            0
        );
        let _descriptor = SecurityDescriptorAllocation(raw_descriptor);
        let mut present = 0;
        let mut dacl = null_mut();
        let mut defaulted = 0;
        assert_ne!(
            unsafe {
                GetSecurityDescriptorDacl(raw_descriptor, &mut present, &mut dacl, &mut defaulted)
            },
            0
        );
        assert_ne!(present, 0);
        let mut raw_ace = null_mut();
        assert_ne!(unsafe { GetAce(dacl, 0, &mut raw_ace) }, 0);
        let ace = unsafe { &*raw_ace.cast::<ACCESS_ALLOWED_ACE>() };
        let sid = (&ace.SidStart as *const u32)
            .cast_mut()
            .cast::<core::ffi::c_void>();
        let private_sid = [1, 2, 0x4f, 0x5a, 0x4d, 0x41, 0, 1, 1, 0, 0, 0, 2, 0, 0, 0];
        unsafe {
            std::ptr::copy_nonoverlapping(
                private_sid.as_ptr(),
                sid.cast::<u8>(),
                private_sid.len(),
            );
        }
        assert_ne!(unsafe { IsValidSid(sid) }, 0);
        let descriptor = unsafe { &mut *raw_descriptor.cast::<SECURITY_DESCRIPTOR>() };
        assert!(unsafe { ServicePipeSecurity::from_raw_descriptor(descriptor) }.is_err());
    }

    #[test]
    fn service_pipe_rejects_builtin_users_allow_ace() {
        let sddl: Vec<u16> = "D:P(A;;GRGW;;;BU)".encode_utf16().chain(Some(0)).collect();
        let mut raw_descriptor = null_mut();
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut raw_descriptor,
                    null_mut(),
                )
            },
            0
        );
        let _descriptor = SecurityDescriptorAllocation(raw_descriptor);
        let descriptor = unsafe { &mut *raw_descriptor.cast::<SECURITY_DESCRIPTOR>() };
        assert!(unsafe { ServicePipeSecurity::from_raw_descriptor(descriptor) }.is_err());
    }

    #[test]
    fn service_pipe_rejects_nt_restricted_allow_ace() {
        let sddl: Vec<u16> = "D:P(A;;GRGW;;;S-1-5-12)"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut raw_descriptor = null_mut();
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut raw_descriptor,
                    null_mut(),
                )
            },
            0
        );
        let _descriptor = SecurityDescriptorAllocation(raw_descriptor);
        let descriptor = unsafe { &mut *raw_descriptor.cast::<SECURITY_DESCRIPTOR>() };
        assert!(unsafe { ServicePipeSecurity::from_raw_descriptor(descriptor) }.is_err());
    }
}

/// A connected pipe whose client has already been authenticated by the
/// injected authority. The raw pipe handle stays private; call
/// `serve_one_request_until` to process one bounded exchange. Dropping this
/// value disconnects and closes the pipe instance.
pub struct AuthorizedPipeConnection {
    pipe: OwnedPipeHandle,
    prefetched_length_high_byte: u8,
    pub session: AuthorizedWindowsSession,
}

impl AuthorizedPipeConnection {
    /// Parse and dispatch one already-read length-prefixed broker frame.
    ///
    /// The caller must read the frame only after this connection has been
    /// returned by `create_and_accept_authorized_pipe`. The operation is
    /// checked against the grants minted for this connection before the
    /// callback is invoked. The dispatcher receives the same absolute
    /// deadline so a runtime bridge can bound its own work.
    pub fn dispatch_frame<F>(
        &self,
        frame: &[u8],
        deadline: Instant,
        dispatch: F,
    ) -> Result<Vec<u8>, PipeFrameError>
    where
        F: FnOnce(
            &AuthorizedWindowsSession,
            &str,
            u32,
            &Value,
            Instant,
        ) -> Result<Value, PipeBrokerFault>,
    {
        let request = decode_request_frame(frame)?;
        if Instant::now() >= deadline {
            return Err(PipeFrameError::DeadlineExpired);
        }
        let operation_granted = self.session.allowed_operations.contains(&request.operation);
        let capability_granted = if matches!(request.operation, 46 | 47) {
            self.session
                .granted_capabilities
                .contains(ozmaos_core_runtime_services::ITEM_PUT_CAPABILITY)
        } else {
            !matches!(request.operation, 14 | 35 | 36 | 37)
                || self
                    .session
                    .granted_capabilities
                    .contains(OZMAFS_READ_CAPABILITY)
        };
        let result = if operation_granted && capability_granted {
            dispatch(
                &self.session,
                &request.request_id,
                request.operation,
                &request.payload,
                deadline,
            )
        } else {
            Err(PipeBrokerFault::Denied)
        };
        let response = encode_response_frame(&request.request_id, result)?;
        if Instant::now() >= deadline {
            return Err(PipeFrameError::DeadlineExpired);
        }
        Ok(response)
    }

    /// Consume this connection to read, dispatch and answer exactly one broker
    /// request before `deadline`. Clients must read the full response and close
    /// the one-request connection; the server waits for peer close before
    /// disconnecting so queued response bytes are not discarded. Extra client
    /// bytes are drained within the same frame-size/deadline budget and are
    /// never dispatched as another request. If close is not observed by the
    /// deadline, this returns a timeout after writing the response; delivery is
    /// uncertain at that transport boundary. Each partial I/O is overlapped,
    /// and timeout cancellation is drained before releasing OVERLAPPED storage.
    pub fn serve_one_request_until<F>(
        self,
        deadline: Instant,
        dispatch: F,
    ) -> Result<(), PipeExchangeError>
    where
        F: FnOnce(
            &AuthorizedWindowsSession,
            &str,
            u32,
            &Value,
            Instant,
        ) -> Result<Value, PipeBrokerFault>,
    {
        let mut prefix = [self.prefetched_length_high_byte, 0, 0, 0];
        read_exact_until(self.pipe.0, &mut prefix[1..], deadline)?;
        let body_len = u32::from_be_bytes(prefix) as usize;
        if body_len == 0 || body_len > MAX_BROKER_FRAME_BYTES {
            return Err(PipeExchangeError::Frame(PipeFrameError::InvalidLength));
        }
        let mut frame = Vec::with_capacity(body_len + prefix.len());
        frame.extend_from_slice(&prefix);
        frame.resize(body_len + prefix.len(), 0);
        read_exact_until(self.pipe.0, &mut frame[prefix.len()..], deadline)?;

        if Instant::now() >= deadline {
            return Err(PipeExchangeError::DeadlineExpired);
        }
        let response = self
            .dispatch_frame(&frame, deadline, dispatch)
            .map_err(PipeExchangeError::Frame)?;
        if Instant::now() >= deadline {
            return Err(PipeExchangeError::DeadlineExpired);
        }
        write_all_until(self.pipe.0, &response, deadline)?;
        wait_for_client_close_or_deadline(self.pipe.0, deadline)
    }

    /// Consume this connection through a host-supplied canonical runtime
    /// bridge. The bridge receives the authorized session, original request
    /// ID, operation number, payload, and absolute deadline before dispatch.
    pub fn serve_one_request_with_bridge<B: CanonicalRuntimeBridge>(
        self,
        deadline: Instant,
        bridge: &mut B,
    ) -> Result<(), PipeExchangeError> {
        self.serve_one_request_until(
            deadline,
            |session, request_id, operation, payload, deadline| {
                dispatch_core_runtime_bridge(
                    bridge, session, request_id, operation, payload, deadline,
                )
            },
        )
    }
}

/// Typed broker faults emitted by the platform-neutral Windows wire adapter.
pub type PipeBrokerFault = ozmaos_broker_contracts::BrokerFault;

const PRIVATE_SETTINGS_CAPABILITY: &str = "org.ozma.app.settings.private";
const OZMAFS_READ_CAPABILITY: &str = "org.ozma.fs.read";
const MAX_SETTINGS_KEY_BYTES: usize = 256;

/// Trusted private-settings scope derived only from an authorized host
/// session. No field in a settings request can select or alter this scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateSettingsScope {
    pub app_id: String,
    pub namespace: String,
    pub app_instance: String,
    pub limits: ozmaos_session_contracts::ManifestSettingsLimits,
    pub instance_continuity_authorized: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PrivateSetting {
    pub revision: u64,
    pub value: Value,
}

/// Receipt details let the dispatch boundary verify that a lookup is an exact
/// replay for this app instance and request payload before returning it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PrivateSettingsReceipt {
    pub request_id: String,
    pub app_instance: String,
    pub key: String,
    pub value: Value,
    pub expected_revision: u64,
    pub revision: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateSettingsBackendError {
    Denied,
    InvalidRequest,
    Conflict,
    NotFound,
    ResourceExhausted,
    OutcomeUncertain,
    BackendUnavailable,
    CorruptState,
}

/// Injectable storage seam for the Windows private-settings operation.
/// Implementations own persistence, atomicity, receipt retention, and aggregate
/// namespace quota enforcement. `put` must atomically recheck request-ID
/// idempotency because a receipt can race between lookup and put. This
/// interface does not qualify any backend.
pub trait PrivateSettingsBackend {
    fn get(
        &mut self,
        scope: &PrivateSettingsScope,
        key: &str,
    ) -> Result<PrivateSetting, PrivateSettingsBackendError>;

    fn put(
        &mut self,
        scope: &PrivateSettingsScope,
        request_id: &str,
        key: &str,
        value: &Value,
        expected_revision: u64,
    ) -> Result<PrivateSettingsReceipt, PrivateSettingsBackendError>;

    fn lookup_receipt(
        &mut self,
        scope: &PrivateSettingsScope,
        request_id: &str,
    ) -> Result<Option<PrivateSettingsReceipt>, PrivateSettingsBackendError>;
}

/// Dispatch SettingsGet (5) and SettingsPut (6) using only grants and scope
/// minted into `AuthorizedWindowsSession`. It rejects request-selected scope
/// fields before any backend call and resolves existing receipts before put.
pub fn dispatch_private_settings<B: PrivateSettingsBackend>(
    session: &AuthorizedWindowsSession,
    request_id: &str,
    operation: u32,
    payload: &Value,
    backend: &mut B,
) -> Result<Value, PipeBrokerFault> {
    let (context, request) = authorized_settings_request(session, request_id, operation, payload)?;
    let mut handler = CoreSettingsHandler::with_session_policy(WindowsSettingsProvider(backend));
    handler.handle(&context, &request)
}

fn authorized_settings_request(
    session: &AuthorizedWindowsSession,
    request_id: &str,
    operation: u32,
    payload: &Value,
) -> Result<(AuthorizedRequestContext<AppSessionContext>, BrokerRequest), PipeBrokerFault> {
    if request_id.len() != 64
        || !request_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(PipeBrokerFault::InvalidRequest);
    }
    let frame = PipeRequestFrame {
        request_id: request_id.to_owned(),
        operation,
        payload: payload.clone(),
    };
    let request = frame.canonical_request(session)?;
    let context = AuthorizedRequestContext::authorize(
        session.context.clone(),
        &request,
        session
            .allowed_operations
            .iter()
            .filter_map(|operation| operation_from_pipe_code(*operation)),
        session.granted_capabilities.iter().cloned(),
    )?;
    Ok((context, request))
}

struct WindowsSettingsProvider<'a, B>(&'a mut B);

impl<B: PrivateSettingsBackend> SettingsProvider for WindowsSettingsProvider<'_, B> {
    fn get(
        &mut self,
        binding: &SettingsBinding,
        key: &str,
    ) -> Result<SettingValue, PipeBrokerFault> {
        let setting = self
            .0
            .get(&windows_settings_scope(binding), key)
            .map_err(map_private_settings_error)?;
        Ok(SettingValue {
            revision: setting.revision,
            value: setting.value,
        })
    }

    fn put(
        &mut self,
        binding: &SettingsBinding,
        request: &SettingsPut,
    ) -> Result<SettingsReceipt, PipeBrokerFault> {
        let scope = windows_settings_scope(binding);
        let receipt = self
            .0
            .put(
                &scope,
                &request.request_id,
                &request.key,
                &request.value,
                request.expected_revision,
            )
            .map_err(map_private_settings_error)?;
        if receipt.app_instance != scope.app_instance {
            return Err(PipeBrokerFault::Uncertain);
        }
        if !receipt_matches_request(
            &receipt,
            &request.request_id,
            &request.key,
            &request.value,
            request.expected_revision,
        ) {
            return Err(PipeBrokerFault::Conflict);
        }
        Ok(SettingsReceipt {
            request_id: receipt.request_id,
            revision: receipt.revision,
        })
    }
}

fn windows_settings_scope(binding: &SettingsBinding) -> PrivateSettingsScope {
    PrivateSettingsScope {
        app_id: binding.app_id.clone(),
        namespace: binding.namespace.clone(),
        app_instance: binding.app_instance.clone(),
        limits: binding.limits.clone(),
        instance_continuity_authorized: binding.instance_continuity_authorized,
    }
}

fn validate_settings_key(key: &str) -> Result<(), PipeBrokerFault> {
    let bytes = key.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_SETTINGS_KEY_BYTES
        || !bytes[0].is_ascii_alphanumeric()
        || !bytes.iter().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'_' | b':' | b'/' | b'-')
        })
    {
        return Err(PipeBrokerFault::InvalidRequest);
    }
    Ok(())
}

fn receipt_matches_request(
    receipt: &PrivateSettingsReceipt,
    request_id: &str,
    key: &str,
    value: &Value,
    expected_revision: u64,
) -> bool {
    receipt.request_id == request_id
        && receipt.key == key
        && receipt.value == *value
        && receipt.expected_revision == expected_revision
        && receipt.revision > 0
}

fn map_private_settings_error(error: PrivateSettingsBackendError) -> PipeBrokerFault {
    match error {
        PrivateSettingsBackendError::Denied => PipeBrokerFault::Denied,
        PrivateSettingsBackendError::InvalidRequest => PipeBrokerFault::InvalidRequest,
        PrivateSettingsBackendError::Conflict => PipeBrokerFault::Conflict,
        PrivateSettingsBackendError::NotFound => PipeBrokerFault::NotFound,
        PrivateSettingsBackendError::ResourceExhausted => PipeBrokerFault::ResourceExhausted,
        PrivateSettingsBackendError::OutcomeUncertain => PipeBrokerFault::Uncertain,
        PrivateSettingsBackendError::BackendUnavailable
        | PrivateSettingsBackendError::CorruptState => PipeBrokerFault::BackendUnavailable,
    }
}

const SETTINGS_SQLITE_SCHEMA_VERSION: i64 = 1;
const SETTINGS_SQLITE_MAX_RECEIPTS: i64 = 4096;
const SETTINGS_SQLITE_MAX_BYTES: u64 = 128 * 1024 * 1024;
const SETTINGS_SQLITE_MAX_ROW_BYTES: i32 = 1_100_000;
const SETTINGS_SQLITE_SETTINGS_TABLE: &str =
    "CREATE TABLE private_settings (app_id TEXT NOT NULL, namespace TEXT NOT NULL, key TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision > 0), value_json TEXT NOT NULL, PRIMARY KEY(app_id,namespace,key)) WITHOUT ROWID";
const SETTINGS_SQLITE_RECEIPTS_TABLE: &str =
    "CREATE TABLE private_settings_receipts (app_id TEXT NOT NULL, namespace TEXT NOT NULL, request_id TEXT NOT NULL, app_instance TEXT NOT NULL, key TEXT NOT NULL, value_json TEXT NOT NULL, expected_revision INTEGER NOT NULL CHECK(expected_revision >= 0), revision INTEGER NOT NULL CHECK(revision > 0), PRIMARY KEY(app_id,namespace,request_id)) WITHOUT ROWID";

/// SQLite settings backend selected by trusted Windows service configuration.
/// The database path is never accepted from an application request. This
/// implementation uses immediate writer transactions and SQLite FULL sync;
/// its lifetime path lease pins the database leaf and every ancestor against
/// replacement while SQLite uses the configured name. It also creates or
/// opens the WAL/SHM sidecars before SQLite starts and holds compatible handles
/// without delete sharing for the database lifetime, preventing sidecar rename
/// or replacement while SQLite uses them. The checked parent DACL excludes
/// untrusted write grants. FULL sync does not qualify storage durability.
pub struct SqlitePrivateSettingsBackend {
    connection: Connection,
    _path_lease: SqliteDatabasePathLease,
}

/// Keeps every configured database path component and the leaf open without
/// delete sharing for the lifetime of the SQLite connection. SQLite's Win32
/// VFS opens the same named file with read/write sharing, so it can coexist
/// with these handles while rename, deletion, and replacement remain denied.
/// The components are opened from the volume root toward the leaf, then each
/// pinned handle is compared with the object resolved by its path and the
/// security policy is checked again while replacement is blocked.
#[derive(Debug)]
pub(crate) struct SqliteDatabasePathLease {
    _handles: Vec<File>,
    _sidecar_handles: Vec<File>,
}

pub(crate) fn pin_sqlite_database_path(
    path: &Path,
    allow_missing_leaf: bool,
) -> Result<(SqliteDatabasePathLease, bool), PrivateSettingsBackendError> {
    pin_sqlite_database_path_inner(path, allow_missing_leaf, || {})
}

#[cfg(test)]
fn pin_sqlite_database_path_with_hook(
    path: &Path,
    allow_missing_leaf: bool,
    after_preflight: impl FnOnce(),
) -> Result<(SqliteDatabasePathLease, bool), PrivateSettingsBackendError> {
    pin_sqlite_database_path_inner(path, allow_missing_leaf, after_preflight)
}

fn pin_sqlite_database_path_inner(
    path: &Path,
    allow_missing_leaf: bool,
    after_preflight: impl FnOnce(),
) -> Result<(SqliteDatabasePathLease, bool), PrivateSettingsBackendError> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    let preflight = snapshot_settings_database_path(path, allow_missing_leaf)?;
    after_preflight();

    let leaf = path.to_path_buf();
    let mut components = path
        .ancestors()
        .skip(1)
        .filter(|candidate| !candidate.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .collect::<Vec<_>>();
    components.reverse();
    let sharing = FILE_SHARE_READ | FILE_SHARE_WRITE;
    let mut pinned_paths: Vec<(PathBuf, File, bool)> = Vec::with_capacity(components.len() + 1);
    for directory in components {
        let handle = OpenOptions::new()
            .read(true)
            .share_mode(sharing)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&directory)
            .map_err(|_error| {
                #[cfg(test)]
                log_settings_acl_rejection(format!(
                    "pin component open path={} error={_error:?}",
                    directory.display()
                ));
                PrivateSettingsBackendError::Denied
            })?;
        let metadata = handle
            .metadata()
            .map_err(|_| PrivateSettingsBackendError::Denied)?;
        if !metadata.is_dir()
            || metadata.file_attributes()
                & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                != 0
            || !preflight.objects.iter().any(|object| {
                object.path == directory && same_windows_file_object(&object.handle, &handle)
            })
        {
            return Err(PrivateSettingsBackendError::Denied);
        }
        let service_sid = process_user_sid(unsafe { GetCurrentProcess() })
            .map_err(|_| PrivateSettingsBackendError::Denied)?;
        // The no-delete-sharing handle keeps this path bound to its object
        // while Windows reads the owner's security descriptor by name.
        if let Err(error) = validate_windows_object_security(&directory, &service_sid, true) {
            #[cfg(test)]
            log_settings_acl_rejection(format!(
                "pin component security path={} error={error:?}",
                directory.display()
            ));
            return Err(error);
        }
        pinned_paths.push((directory, handle, true));
    }

    if preflight.leaf_missing && !allow_missing_leaf {
        return Err(PrivateSettingsBackendError::Denied);
    }
    let (leaf_handle, existed) = match OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(sharing)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&leaf)
    {
        Ok(handle) => (handle, true),
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                && allow_missing_leaf
                && preflight.leaf_missing =>
        {
            let created = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .share_mode(sharing)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&leaf);
            match created {
                Ok(handle) => (handle, false),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    let handle = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .share_mode(sharing)
                        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                        .open(&leaf)
                        .map_err(|_| PrivateSettingsBackendError::Denied)?;
                    (handle, true)
                }
                Err(_error) => {
                    #[cfg(test)]
                    log_settings_acl_rejection(format!(
                        "pin leaf create path={} error={_error:?}",
                        leaf.display()
                    ));
                    return Err(PrivateSettingsBackendError::Denied);
                }
            }
        }
        Err(_error) => {
            #[cfg(test)]
            log_settings_acl_rejection(format!(
                "pin leaf open path={} error={_error:?}",
                leaf.display()
            ));
            return Err(PrivateSettingsBackendError::Denied);
        }
    };
    if existed == preflight.leaf_missing {
        // The leaf appeared after an absent preflight, or disappeared after a
        // present preflight. Either changes the object selected by this path.
        return Err(PrivateSettingsBackendError::Denied);
    }
    let pinned_leaf = leaf_handle
        .metadata()
        .map_err(|_| PrivateSettingsBackendError::Denied)?;
    let leaf_matches_preflight = if preflight.leaf_missing {
        !existed
    } else {
        preflight.objects.iter().any(|object| {
            object.path == leaf && same_windows_file_object(&object.handle, &leaf_handle)
        })
    };
    if !pinned_leaf.is_file()
        || pinned_leaf.file_attributes()
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
            != 0
        || !leaf_matches_preflight
    {
        return Err(PrivateSettingsBackendError::Denied);
    }
    let service_sid = process_user_sid(unsafe { GetCurrentProcess() })
        .map_err(|_| PrivateSettingsBackendError::Denied)?;
    // The no-delete-sharing leaf handle keeps the path stable during this
    // query; identity is checked again before the SQLite open.
    if let Err(error) = validate_windows_object_security(&leaf, &service_sid, false) {
        #[cfg(test)]
        log_settings_acl_rejection(format!(
            "pin leaf security path={} error={error:?}",
            leaf.display()
        ));
        return Err(error);
    }
    pinned_paths.push((leaf, leaf_handle, false));

    // Check that every path name still resolves to the object pinned by its
    // no-delete-sharing handle before SQLite opens by name.
    for (object_path, handle, is_directory) in &pinned_paths {
        let mut options = OpenOptions::new();
        options.read(true).share_mode(sharing);
        options.custom_flags(
            FILE_FLAG_OPEN_REPARSE_POINT
                | if *is_directory {
                    FILE_FLAG_BACKUP_SEMANTICS
                } else {
                    0
                },
        );
        if !*is_directory {
            options.write(true);
        }
        let current = options.open(object_path).map_err(|_error| {
            #[cfg(test)]
            log_settings_acl_rejection(format!(
                "pin final reopen path={} error={_error:?}",
                object_path.display()
            ));
            PrivateSettingsBackendError::Denied
        })?;
        if !same_windows_file_object(handle, &current) {
            #[cfg(test)]
            log_settings_acl_rejection(format!(
                "pin final identity mismatch path={}",
                object_path.display()
            ));
            return Err(PrivateSettingsBackendError::Denied);
        }
    }

    let sidecar_handles = pin_sqlite_database_sidecars(path, &preflight.sidecars)?;
    drop(preflight);
    Ok((
        SqliteDatabasePathLease {
            _handles: pinned_paths
                .into_iter()
                .map(|(_, handle, _)| handle)
                .collect(),
            _sidecar_handles: sidecar_handles,
        },
        existed,
    ))
}

#[derive(Debug)]
struct SettingsDatabasePathSnapshot {
    objects: Vec<PinnedSettingsPathObject>,
    leaf_missing: bool,
    sidecars: Vec<Option<PinnedSettingsPathObject>>,
}

#[derive(Debug)]
struct PinnedSettingsPathObject {
    path: PathBuf,
    handle: File,
}

fn snapshot_settings_database_path(
    path: &Path,
    allow_missing_leaf: bool,
) -> Result<SettingsDatabasePathSnapshot, PrivateSettingsBackendError> {
    snapshot_settings_database_path_inner(path, allow_missing_leaf, || {})
}

#[cfg(test)]
fn snapshot_settings_database_path_with_hook(
    path: &Path,
    allow_missing_leaf: bool,
    before_first_sidecar_open: impl FnOnce(),
) -> Result<SettingsDatabasePathSnapshot, PrivateSettingsBackendError> {
    snapshot_settings_database_path_inner(path, allow_missing_leaf, before_first_sidecar_open)
}

fn snapshot_settings_database_path_inner(
    path: &Path,
    allow_missing_leaf: bool,
    before_first_sidecar_open: impl FnOnce(),
) -> Result<SettingsDatabasePathSnapshot, PrivateSettingsBackendError> {
    use std::path::Component;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err(PrivateSettingsBackendError::Denied);
    }
    let service_sid = process_user_sid(unsafe { GetCurrentProcess() })
        .map_err(|_| PrivateSettingsBackendError::Denied)?;
    let mut components = path
        .ancestors()
        .filter(|candidate| !candidate.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .collect::<Vec<_>>();
    components.reverse();
    if components.is_empty() {
        return Err(PrivateSettingsBackendError::Denied);
    }

    let mut objects = Vec::with_capacity(components.len());
    let mut leaf_missing = false;
    let sharing = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let last = components.len() - 1;
    for (index, candidate) in components.into_iter().enumerate() {
        let is_leaf = index == last;
        let mut options = OpenOptions::new();
        options.read(true).share_mode(sharing).custom_flags(
            FILE_FLAG_OPEN_REPARSE_POINT
                | if is_leaf {
                    0
                } else {
                    FILE_FLAG_BACKUP_SEMANTICS
                },
        );
        let handle = match options.open(&candidate) {
            Ok(handle) => handle,
            Err(error)
                if is_leaf && allow_missing_leaf && error.kind() == io::ErrorKind::NotFound =>
            {
                leaf_missing = true;
                break;
            }
            Err(_error) => {
                #[cfg(test)]
                log_settings_acl_rejection(format!(
                    "snapshot open path={} error={_error:?}",
                    candidate.display()
                ));
                return Err(PrivateSettingsBackendError::Denied);
            }
        };
        let metadata = handle
            .metadata()
            .map_err(|_| PrivateSettingsBackendError::Denied)?;
        if metadata.file_attributes()
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
            != 0
            || if is_leaf {
                !metadata.is_file()
            } else {
                !metadata.is_dir()
            }
        {
            return Err(PrivateSettingsBackendError::Denied);
        }
        if let Err(error) = validate_windows_object_security(&candidate, &service_sid, !is_leaf) {
            #[cfg(test)]
            log_settings_acl_rejection(format!(
                "snapshot security path={} error={error:?}",
                candidate.display()
            ));
            return Err(error);
        }
        let mut current_options = OpenOptions::new();
        current_options.read(true).share_mode(sharing).custom_flags(
            FILE_FLAG_OPEN_REPARSE_POINT
                | if is_leaf {
                    0
                } else {
                    FILE_FLAG_BACKUP_SEMANTICS
                },
        );
        let current = current_options.open(&candidate).map_err(|_error| {
            #[cfg(test)]
            log_settings_acl_rejection(format!(
                "snapshot reopen path={} error={_error:?}",
                candidate.display()
            ));
            PrivateSettingsBackendError::Denied
        })?;
        if !same_windows_file_object(&handle, &current) {
            return Err(PrivateSettingsBackendError::Denied);
        }
        objects.push(PinnedSettingsPathObject {
            path: candidate,
            handle,
        });
    }
    let mut sidecars = Vec::with_capacity(2);
    // Test hook at the actual pre-acquisition boundary: the main database
    // path has been checked, but neither WAL nor SHM has an identity handle.
    before_first_sidecar_open();
    for suffix in ["-wal", "-shm"] {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        let sidecar_path = PathBuf::from(name);
        let handle = match OpenOptions::new()
            .read(true)
            .share_mode(sharing)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&sidecar_path)
        {
            Ok(handle) => handle,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                sidecars.push(None);
                continue;
            }
            Err(_error) => {
                #[cfg(test)]
                log_settings_acl_rejection(format!(
                    "snapshot sidecar open path={} error={_error:?}",
                    sidecar_path.display()
                ));
                return Err(PrivateSettingsBackendError::Denied);
            }
        };
        let metadata = handle
            .metadata()
            .map_err(|_| PrivateSettingsBackendError::Denied)?;
        if !metadata.is_file()
            || metadata.file_attributes()
                & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                != 0
            || metadata.len() > SETTINGS_SQLITE_MAX_BYTES
        {
            return Err(PrivateSettingsBackendError::CorruptState);
        }
        validate_settings_database_path(&sidecar_path, false)?;
        let current = OpenOptions::new()
            .read(true)
            .share_mode(sharing)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&sidecar_path)
            .map_err(|_| PrivateSettingsBackendError::Denied)?;
        if !same_windows_file_object(&handle, &current) {
            return Err(PrivateSettingsBackendError::Denied);
        }
        sidecars.push(Some(PinnedSettingsPathObject {
            path: sidecar_path,
            handle,
        }));
    }
    Ok(SettingsDatabasePathSnapshot {
        objects,
        leaf_missing,
        sidecars,
    })
}

fn pin_sqlite_database_sidecars(
    path: &Path,
    expected: &[Option<PinnedSettingsPathObject>],
) -> Result<Vec<File>, PrivateSettingsBackendError> {
    pin_sqlite_database_sidecars_with(path, expected, |_| false)
}

#[cfg(test)]
fn pin_sqlite_database_sidecars_with_failure_after(
    path: &Path,
    expected: &[Option<PinnedSettingsPathObject>],
    fail_after: usize,
) -> Result<Vec<File>, PrivateSettingsBackendError> {
    pin_sqlite_database_sidecars_with(path, expected, |acquired| acquired == fail_after)
}

fn pin_sqlite_database_sidecars_with(
    path: &Path,
    expected: &[Option<PinnedSettingsPathObject>],
    should_fail: impl Fn(usize) -> bool,
) -> Result<Vec<File>, PrivateSettingsBackendError> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    if expected.len() != 2 {
        return Err(PrivateSettingsBackendError::Denied);
    }
    // Retain whether each handle belongs to a sidecar created by this exact
    // acquisition. On rollback, close the no-delete-share identity handles,
    // reopen only created paths with DELETE access, compare stable file IDs,
    // and mark matching handles for deletion. Existing WAL files are never
    // deleted because they may contain committed data needed at reopen.
    let mut handles: Vec<(File, bool, PathBuf)> = Vec::with_capacity(2);
    let acquired = (|| {
        for (index, suffix) in ["-wal", "-shm"].iter().enumerate() {
            if should_fail(handles.len()) {
                return Err(PrivateSettingsBackendError::Denied);
            }
            let mut sidecar = path.as_os_str().to_os_string();
            sidecar.push(suffix);
            let sidecar_path = PathBuf::from(sidecar);
            let sharing = FILE_SHARE_READ | FILE_SHARE_WRITE;
            let open = || {
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .share_mode(sharing)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                    .open(&sidecar_path)
            };
            let (handle, created) = match (&expected[index], open()) {
                (Some(expected), Ok(handle))
                    if same_windows_file_object(&expected.handle, &handle) =>
                {
                    (handle, false)
                }
                (Some(_), _result) => {
                    #[cfg(test)]
                    log_settings_acl_rejection(format!(
                        "pin sidecar existing path={} result={_result:?}",
                        sidecar_path.display()
                    ));
                    return Err(PrivateSettingsBackendError::Denied);
                }
                (None, Err(error)) if error.kind() == io::ErrorKind::NotFound => {
                    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
                    let create = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create_new(true)
                        .share_mode(sharing)
                        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                        .open(&sidecar_path);
                    match create {
                        Ok(handle) => (handle, true),
                        Err(_error) => {
                            #[cfg(test)]
                            log_settings_acl_rejection(format!(
                                "pin sidecar create path={} error={_error:?}",
                                sidecar_path.display()
                            ));
                            return Err(PrivateSettingsBackendError::Denied);
                        }
                    }
                }
                (None, _result) => {
                    #[cfg(test)]
                    log_settings_acl_rejection(format!(
                        "pin sidecar open path={} result={_result:?}",
                        sidecar_path.display()
                    ));
                    return Err(PrivateSettingsBackendError::Denied);
                }
            };
            handles.push((handle, created, sidecar_path.clone()));
            let handle = &handles.last().expect("sidecar handle just inserted").0;
            let metadata = handle
                .metadata()
                .map_err(|_| PrivateSettingsBackendError::Denied)?;
            if !metadata.is_file()
                || metadata.file_attributes()
                    & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                    != 0
                || metadata.len() > SETTINGS_SQLITE_MAX_BYTES
            {
                return Err(PrivateSettingsBackendError::CorruptState);
            }
            if let Err(error) = validate_settings_database_path(&sidecar_path, false) {
                #[cfg(test)]
                log_settings_acl_rejection(format!(
                    "pin sidecar security path={} error={error:?}",
                    sidecar_path.display()
                ));
                return Err(error);
            }
            // The retained pin handle has only read/write access and omits
            // FILE_SHARE_DELETE, so SQLite and this same-object observer can
            // open it while replacement remains blocked. Rollback obtains
            // DELETE only after dropping the pin handles.
            let current = OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(sharing | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&sidecar_path)
                .map_err(|_error| {
                    #[cfg(test)]
                    log_settings_acl_rejection(format!(
                        "pin sidecar reopen path={} error={_error:?}",
                        sidecar_path.display()
                    ));
                    PrivateSettingsBackendError::Denied
                })?;
            if !same_windows_file_object(&handle, &current) {
                return Err(PrivateSettingsBackendError::Denied);
            }
            drop(current);
        }
        Ok(())
    })();
    if let Err(error) = acquired {
        // Drop every no-delete-share identity pin before reopening a created
        // sidecar with DELETE access. The parent directories remain pinned and
        // their validated ACL prevents untrusted replacement during rollback.
        let created = handles
            .iter()
            .filter(|(_, was_created, _)| *was_created)
            .map(|(handle, _, path)| (path.clone(), windows_file_identity(handle)))
            .collect::<Vec<_>>();
        drop(handles);
        let mut rollback_complete = true;
        for (path, identity) in created {
            rollback_complete &= identity
                .is_some_and(|identity| delete_created_sqlite_sidecar_if_same(&path, identity));
        }
        return Err(if rollback_complete {
            error
        } else {
            PrivateSettingsBackendError::CorruptState
        });
    }
    Ok(handles.into_iter().map(|(handle, _, _)| handle).collect())
}

/// Mark a SQLite sidecar for deletion through its open handle after identity
/// has been checked against the creating acquisition's recorded file ID.
fn delete_opened_sqlite_sidecar(handle: &File) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{
        FileDispositionInfo, SetFileInformationByHandle, FILE_DISPOSITION_INFO,
    };
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    unsafe {
        SetFileInformationByHandle(
            handle.as_raw_handle() as HANDLE,
            FileDispositionInfo,
            &disposition as *const _ as *const _,
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        ) != 0
    }
}

fn same_windows_file_object(left: &File, right: &File) -> bool {
    windows_file_identity(left)
        .is_some_and(|left_identity| windows_file_identity(right) == Some(left_identity))
}

fn windows_file_identity(file: &File) -> Option<(u32, u32, u32)> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };
    let mut information = unsafe { std::mem::zeroed::<BY_HANDLE_FILE_INFORMATION>() };
    if unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut information) } == 0
    {
        return None;
    }
    Some((
        information.dwVolumeSerialNumber,
        information.nFileIndexHigh,
        information.nFileIndexLow,
    ))
}

/// Reopen and delete only the same file object recorded when this acquisition
/// created it. The read/write pin handle is closed before this helper so the
/// delete handle does not violate the pin handle's no-delete share mode.
fn delete_created_sqlite_sidecar_if_same(path: &Path, expected_identity: (u32, u32, u32)) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    let handle = match OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    {
        Ok(handle) => handle,
        Err(_) => return false,
    };
    windows_file_identity(&handle) == Some(expected_identity)
        && delete_opened_sqlite_sidecar(&handle)
}

/// Validate every path component through a share-delete handle, query its
/// security descriptor by name, then compare the current path identity with
/// the retained handle. The SQLite lease repeats the security check while
/// no-delete-sharing handles prevent replacement before SQLite opens.
fn validate_settings_database_path(
    path: &Path,
    allow_missing_leaf: bool,
) -> Result<(), PrivateSettingsBackendError> {
    use std::path::Component;

    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err(PrivateSettingsBackendError::Denied);
    }
    let service_sid = process_user_sid(unsafe { GetCurrentProcess() })
        .map_err(|_| PrivateSettingsBackendError::Denied)?;
    let mut saw_leaf = false;
    for candidate in path.ancestors() {
        let is_leaf = !saw_leaf;
        saw_leaf = true;
        let metadata = match fs::symlink_metadata(candidate) {
            Ok(metadata) => metadata,
            Err(error)
                if is_leaf && allow_missing_leaf && error.kind() == io::ErrorKind::NotFound =>
            {
                continue;
            }
            Err(_) => return Err(PrivateSettingsBackendError::Denied),
        };
        if metadata.file_type().is_symlink()
            || metadata.file_attributes()
                & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                != 0
            || (is_leaf && !metadata.is_file())
            || (!is_leaf && !metadata.is_dir())
        {
            return Err(PrivateSettingsBackendError::Denied);
        }
        if let Err(error) =
            validate_windows_object_security(candidate, &service_sid, metadata.is_dir())
        {
            eprintln!(
                "settings-path diagnostic: ACL rejected candidate={} directory={} error={error:?}",
                candidate.display(),
                metadata.is_dir()
            );
            return Err(error);
        }
    }
    Ok(())
}

fn validate_windows_object_security(
    path: &Path,
    service_sid: &[u8],
    is_directory: bool,
) -> Result<(), PrivateSettingsBackendError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| PrivateSettingsBackendError::Denied)?;
    if metadata.file_type().is_symlink()
        || metadata.file_attributes()
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
            != 0
        || if is_directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file()
        }
    {
        #[cfg(test)]
        log_settings_acl_rejection(format!(
            "metadata mismatch path={} symlink={} reparse={:#x} directory_expected={} is_dir={} is_file={}",
            path.display(),
            metadata.file_type().is_symlink(),
            metadata.file_attributes() & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT,
            is_directory,
            metadata.is_dir(),
            metadata.is_file()
        ));
        return Err(PrivateSettingsBackendError::Denied);
    }
    let path_wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut owner = null_mut();
    let mut dacl = null_mut();
    let mut descriptor = null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            path_wide.as_ptr(),
            SE_FILE_OBJECT,
            windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION
                | windows_sys::Win32::Security::DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    let _descriptor = SecurityDescriptorAllocation(descriptor);
    if status != 0 || descriptor.is_null() || owner.is_null() || dacl.is_null() {
        #[cfg(test)]
        log_settings_acl_rejection(format!(
            "GetNamedSecurityInfo path={} status={} descriptor_null={} owner_null={} dacl_null={}",
            path.display(),
            status,
            descriptor.is_null(),
            owner.is_null(),
            dacl.is_null()
        ));
        return Err(PrivateSettingsBackendError::Denied);
    }
    let result =
        validate_settings_security_descriptor(owner, dacl, descriptor, service_sid, is_directory);
    #[cfg(test)]
    if result.is_err() {
        log_settings_acl_rejection(format!(
            "descriptor rejected path={} owner={:02x?} service={:02x?}",
            path.display(),
            copy_security_sid(owner).ok(),
            service_sid
        ));
    }
    result
}

fn validate_settings_security_descriptor(
    owner: *mut core::ffi::c_void,
    dacl: *mut windows_sys::Win32::Security::ACL,
    descriptor: *mut core::ffi::c_void,
    service_sid: &[u8],
    is_directory: bool,
) -> Result<(), PrivateSettingsBackendError> {
    if unsafe { IsValidSecurityDescriptor(descriptor) } == 0
        || unsafe { IsValidSid(owner) } == 0
        || unsafe { IsValidAcl(dacl) } == 0
    {
        #[cfg(test)]
        log_settings_acl_rejection("invalid descriptor, owner SID, or DACL".to_owned());
        return Err(PrivateSettingsBackendError::Denied);
    }
    let owner_sid = copy_security_sid(owner)?;
    if !trusted_settings_owner(&owner_sid, service_sid) {
        #[cfg(test)]
        log_settings_acl_rejection(format!(
            "untrusted owner owner={owner_sid:02x?} service={service_sid:02x?}"
        ));
        return Err(PrivateSettingsBackendError::Denied);
    }

    let mut information = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    if unsafe {
        GetAclInformation(
            dacl,
            (&mut information as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
        || information.AceCount > MAX_ACL_ACE_COUNT
    {
        #[cfg(test)]
        log_settings_acl_rejection(format!(
            "invalid ACL information count={} max={MAX_ACL_ACE_COUNT}",
            information.AceCount
        ));
        return Err(PrivateSettingsBackendError::Denied);
    }
    for index in 0..information.AceCount {
        let mut raw_ace = null_mut();
        if unsafe { GetAce(dacl, index, &mut raw_ace) } == 0 || raw_ace.is_null() {
            #[cfg(test)]
            log_settings_acl_rejection(format!("GetAce failed index={index}"));
            return Err(PrivateSettingsBackendError::Denied);
        }
        let header = unsafe { &*raw_ace.cast::<windows_sys::Win32::Security::ACE_HEADER>() };
        // An inherit-only ACE grants no access to this object. Every child
        // path component is checked independently, where Windows has already
        // applied inheritance and replaced CREATOR OWNER with the real SID.
        if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 {
            continue;
        }
        match header.AceType {
            0 => {
                let sid_offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
                let ace_size = usize::from(header.AceSize);
                if ace_size < sid_offset + 8 {
                    #[cfg(test)]
                    log_settings_acl_rejection(format!(
                        "short allowed ACE index={index} size={ace_size} sid_offset={sid_offset}"
                    ));
                    return Err(PrivateSettingsBackendError::Denied);
                }
                let ace = unsafe { &*raw_ace.cast::<ACCESS_ALLOWED_ACE>() };
                let write_mask = ace.Mask & WRITE_ACCESS_MASK;
                if write_mask == 0 || is_non_destructive_child_create(write_mask, is_directory) {
                    // Adding a child directory cannot modify or replace an
                    // existing path component. All other write-capable
                    // directory rights (including FILE_ADD_FILE and
                    // FILE_DELETE_CHILD) remain denied for untrusted SIDs.
                    continue;
                }
                let sid = (&ace.SidStart as *const u32)
                    .cast_mut()
                    .cast::<core::ffi::c_void>();
                let sid_header = sid.cast::<u8>();
                let sid_subauthority_count = unsafe { *sid_header.add(1) } as usize;
                let sid_size = 8_usize
                    .checked_add(sid_subauthority_count.saturating_mul(size_of::<u32>()))
                    .ok_or(PrivateSettingsBackendError::Denied)?;
                if sid_size > ace_size - sid_offset || unsafe { IsValidSid(sid) } == 0 {
                    #[cfg(test)]
                    log_settings_acl_rejection(format!(
                        "invalid SID in ACE index={index} sid_size={sid_size} ace_size={ace_size}"
                    ));
                    return Err(PrivateSettingsBackendError::Denied);
                }
                let sid = copy_security_sid(sid)?;
                if !trusted_settings_owner(&sid, service_sid) && sid != owner_sid {
                    #[cfg(test)]
                    log_settings_acl_rejection(format!(
                        "untrusted write ACE index={index} mask={:#010x} sid={sid:02x?} owner={owner_sid:02x?} service={service_sid:02x?}",
                        ace.Mask
                    ));
                    return Err(PrivateSettingsBackendError::Denied);
                }
            }
            // Object and callback allow ACEs can grant rights through fields
            // this validator does not interpret; reject them conservatively.
            // Deny, audit, and mandatory-label ACEs cannot grant write access.
            1 | 2 | 3 | 6 | 7 | 8 | 10 | 12 | 13 | 14 | 15 | 16 | 17 => {}
            _ => {
                #[cfg(test)]
                log_settings_acl_rejection(format!(
                    "unknown ACE type={} index={index}",
                    header.AceType
                ));
                return Err(PrivateSettingsBackendError::Denied);
            }
        }
    }
    Ok(())
}

/// Require a service-owned regular file with trusted ancestors, owner, and
/// DACL before it is used to select authority or launch policy. The SQLite
/// path check is reused so config, catalog, and executable files receive the
/// same reparse and write-access checks as private service state.
pub fn validate_trusted_service_file(path: impl AsRef<Path>) -> Result<(), PipeBrokerFault> {
    validate_settings_database_path(path.as_ref(), false).map_err(|_| PipeBrokerFault::Denied)
}

struct SecurityDescriptorAllocation(*mut core::ffi::c_void);

impl Drop for SecurityDescriptorAllocation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { LocalFree(self.0) };
        }
    }
}

fn copy_security_sid(sid: *mut core::ffi::c_void) -> Result<Vec<u8>, PrivateSettingsBackendError> {
    let length = unsafe { GetLengthSid(sid) } as usize;
    if length == 0 || length > MAX_SID_BYTES {
        return Err(PrivateSettingsBackendError::Denied);
    }
    let mut bytes = vec![0; length];
    if unsafe { CopySid(length as u32, bytes.as_mut_ptr().cast(), sid) } == 0 {
        return Err(PrivateSettingsBackendError::Denied);
    }
    Ok(bytes)
}

fn trusted_settings_owner(owner_sid: &[u8], service_sid: &[u8]) -> bool {
    const SYSTEM_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    const ADMINISTRATORS_SID: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
    const TRUSTED_INSTALLER_SID: [u8; 32] = [
        1, 6, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0, 181, 137, 251, 56, 25, 132, 194, 203, 92, 108, 35,
        109, 87, 0, 119, 110, 192, 2, 100, 135,
    ];
    owner_sid == service_sid
        || owner_sid == SYSTEM_SID
        || owner_sid == ADMINISTRATORS_SID
        || owner_sid == TRUSTED_INSTALLER_SID
}

impl SqlitePrivateSettingsBackend {
    /// Open or initialize one host-selected database. Existing files with an
    /// unknown schema, malformed state, or failed integrity check are rejected
    /// instead of being reset.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, PrivateSettingsBackendError> {
        let path = path.as_ref();
        let (path_lease, existed) = pin_sqlite_database_path(path, true)?;
        let metadata =
            fs::metadata(path).map_err(|_| PrivateSettingsBackendError::BackendUnavailable)?;
        if (existed
            && (!metadata.is_file()
                || metadata.len() == 0
                || metadata.len() > SETTINGS_SQLITE_MAX_BYTES))
            || (!existed && metadata.len() != 0)
        {
            return Err(PrivateSettingsBackendError::CorruptState);
        }
        let connection = Connection::open(path).map_err(map_sqlite_error)?;
        connection
            .busy_timeout(Duration::from_secs(2))
            .map_err(map_sqlite_error)?;
        connection
            .set_limit(
                SqliteLimit::SQLITE_LIMIT_LENGTH,
                SETTINGS_SQLITE_MAX_ROW_BYTES,
            )
            .map_err(map_sqlite_error)?;
        connection
            .execute_batch(
                "PRAGMA foreign_keys=ON;
                 PRAGMA journal_mode=WAL;
                 PRAGMA synchronous=FULL;
                 PRAGMA trusted_schema=OFF;",
            )
            .map_err(map_sqlite_error)?;

        if existed {
            validate_settings_database(&connection)?;
        } else {
            let transaction = connection
                .unchecked_transaction()
                .map_err(map_sqlite_error)?;
            let schema = format!(
                "{}; {}; PRAGMA user_version=1;",
                SETTINGS_SQLITE_SETTINGS_TABLE, SETTINGS_SQLITE_RECEIPTS_TABLE
            );
            transaction
                .execute_batch(&schema)
                .map_err(map_sqlite_error)?;
            transaction.commit().map_err(map_sqlite_error)?;
        }
        let pages: i64 = connection
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .map_err(map_sqlite_error)?;
        let page_size: i64 = connection
            .query_row("PRAGMA page_size", [], |row| row.get(0))
            .map_err(map_sqlite_error)?;
        if page_size <= 0 {
            return Err(PrivateSettingsBackendError::CorruptState);
        }
        let max_pages = (SETTINGS_SQLITE_MAX_BYTES / page_size as u64) as i64;
        connection
            .pragma_update(None, "max_page_count", max_pages)
            .map_err(map_sqlite_error)?;
        if pages < 0
            || pages > max_pages
            || pages
                .checked_mul(page_size)
                .is_none_or(|bytes| bytes as u64 > SETTINGS_SQLITE_MAX_BYTES)
        {
            return Err(PrivateSettingsBackendError::CorruptState);
        }
        let journal_mode: String = connection
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .map_err(map_sqlite_error)?;
        let synchronous: i64 = connection
            .query_row("PRAGMA synchronous", [], |row| row.get(0))
            .map_err(map_sqlite_error)?;
        if !journal_mode.eq_ignore_ascii_case("wal") || synchronous != 2 {
            return Err(PrivateSettingsBackendError::BackendUnavailable);
        }
        // Check the created/opened database object as well: a new file may
        // inherit an unsafe ACL from its parent directory.
        validate_settings_database_path(path, false)?;
        check_settings_sidecar(path, "-wal", false)?;
        check_settings_sidecar(path, "-shm", false)?;
        Ok(Self {
            connection,
            _path_lease: path_lease,
        })
    }

    fn validate_scope(scope: &PrivateSettingsScope) -> Result<(), PrivateSettingsBackendError> {
        scope
            .limits
            .validate()
            .map_err(|_| PrivateSettingsBackendError::InvalidRequest)?;
        for value in [&scope.app_id, &scope.namespace, &scope.app_instance] {
            if !valid_settings_identifier(value) {
                return Err(PrivateSettingsBackendError::InvalidRequest);
            }
        }
        Ok(())
    }

    fn read_value(
        json: String,
        max_value_bytes: usize,
    ) -> Result<Value, PrivateSettingsBackendError> {
        if json.len() > max_value_bytes || json.len() > SETTINGS_SQLITE_MAX_ROW_BYTES as usize {
            return Err(PrivateSettingsBackendError::CorruptState);
        }
        let value: StrictJsonValue =
            serde_json::from_str(&json).map_err(|_| PrivateSettingsBackendError::CorruptState)?;
        let canonical = serde_json::to_string(&value.0)
            .map_err(|_| PrivateSettingsBackendError::CorruptState)?;
        if canonical != json {
            return Err(PrivateSettingsBackendError::CorruptState);
        }
        Ok(value.0)
    }
}

fn check_settings_sidecar(
    path: &Path,
    suffix: &str,
    allow_missing: bool,
) -> Result<(), PrivateSettingsBackendError> {
    // Retained sidecar handles in SqliteDatabasePathLease prevent path
    // replacement while SQLite has the database open; this check validates
    // the currently resolved object and its policy at provider boundaries.
    let mut sidecar = path.as_os_str().to_os_string();
    sidecar.push(suffix);
    let sidecar_path = Path::new(&sidecar);
    let metadata = match fs::symlink_metadata(sidecar_path) {
        Ok(_) if allow_missing => return Err(PrivateSettingsBackendError::CorruptState),
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(PrivateSettingsBackendError::BackendUnavailable),
    };
    if metadata.file_attributes()
        & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
        != 0
    {
        return Err(PrivateSettingsBackendError::Denied);
    }
    if !metadata.is_file() || metadata.len() > SETTINGS_SQLITE_MAX_BYTES {
        return Err(PrivateSettingsBackendError::CorruptState);
    }
    validate_settings_database_path(sidecar_path, false)
}

impl PrivateSettingsBackend for SqlitePrivateSettingsBackend {
    fn get(
        &mut self,
        scope: &PrivateSettingsScope,
        key: &str,
    ) -> Result<PrivateSetting, PrivateSettingsBackendError> {
        Self::validate_scope(scope)?;
        validate_settings_key(key).map_err(|_| PrivateSettingsBackendError::InvalidRequest)?;
        let row = self
            .connection
            .query_row(
                "SELECT revision,value_json FROM private_settings \
                 WHERE app_id=?1 AND namespace=?2 AND key=?3",
                params![scope.app_id, scope.namespace, key],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()
            .map_err(map_sqlite_error)?
            .ok_or(PrivateSettingsBackendError::NotFound)?;
        if row.0 <= 0 {
            return Err(PrivateSettingsBackendError::CorruptState);
        }
        let value = Self::read_value(row.1, scope.limits.max_value_bytes)?;
        Ok(PrivateSetting {
            revision: row.0 as u64,
            value,
        })
    }

    fn put(
        &mut self,
        scope: &PrivateSettingsScope,
        request_id: &str,
        key: &str,
        value: &Value,
        expected_revision: u64,
    ) -> Result<PrivateSettingsReceipt, PrivateSettingsBackendError> {
        Self::validate_scope(scope)?;
        validate_sqlite_request_id(request_id)?;
        validate_settings_key(key).map_err(|_| PrivateSettingsBackendError::InvalidRequest)?;
        let value_json = serde_json::to_string(value)
            .map_err(|_| PrivateSettingsBackendError::InvalidRequest)?;
        let value_bytes = value_json.len();
        if value_bytes > scope.limits.max_value_bytes
            || value_bytes > SETTINGS_SQLITE_MAX_ROW_BYTES as usize
            || key.len().saturating_add(value_bytes) > scope.limits.total_limit()
        {
            return Err(PrivateSettingsBackendError::ResourceExhausted);
        }
        let expected_sql = i64::try_from(expected_revision)
            .map_err(|_| PrivateSettingsBackendError::ResourceExhausted)?;

        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_error)?;
        let old_receipt = transaction
            .query_row(
                "SELECT app_instance,key,value_json,expected_revision,revision \
                 FROM private_settings_receipts \
                 WHERE app_id=?1 AND namespace=?2 AND request_id=?3",
                params![scope.app_id, scope.namespace, request_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sqlite_error)?;
        if let Some((old_instance, old_key, old_value, old_expected, revision)) = old_receipt {
            if old_instance != scope.app_instance || !scope.instance_continuity_authorized {
                return Err(PrivateSettingsBackendError::OutcomeUncertain);
            }
            let old_value = Self::read_value(old_value, scope.limits.max_value_bytes)?;
            if old_key != key
                || old_value != *value
                || old_expected != expected_sql
                || revision <= 0
            {
                return Err(PrivateSettingsBackendError::Conflict);
            }
            transaction
                .commit()
                .map_err(|_| PrivateSettingsBackendError::OutcomeUncertain)?;
            return Ok(PrivateSettingsReceipt {
                request_id: request_id.to_owned(),
                app_instance: scope.app_instance.clone(),
                key: key.to_owned(),
                value: value.clone(),
                expected_revision,
                revision: revision as u64,
            });
        }

        let receipt_count: i64 = transaction
            .query_row(
                "SELECT count(*) FROM private_settings_receipts",
                [],
                |row| row.get(0),
            )
            .map_err(map_sqlite_error)?;
        if receipt_count >= SETTINGS_SQLITE_MAX_RECEIPTS {
            return Err(PrivateSettingsBackendError::ResourceExhausted);
        }
        let current_revision: i64 = transaction
            .query_row(
                "SELECT revision FROM private_settings \
                 WHERE app_id=?1 AND namespace=?2 AND key=?3",
                params![scope.app_id, scope.namespace, key],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_sqlite_error)?
            .unwrap_or(0);
        if current_revision < 0 {
            return Err(PrivateSettingsBackendError::CorruptState);
        }
        if current_revision != expected_sql {
            return Err(PrivateSettingsBackendError::Conflict);
        }

        let current_total: i64 = transaction
            .query_row(
                "SELECT coalesce(sum(length(key)+length(value_json)),0) \
                 FROM private_settings WHERE app_id=?1 AND namespace=?2",
                params![scope.app_id, scope.namespace],
                |row| row.get(0),
            )
            .map_err(map_sqlite_error)?;
        let previous_bytes: i64 = transaction
            .query_row(
                "SELECT coalesce(length(key)+length(value_json),0) \
                 FROM private_settings WHERE app_id=?1 AND namespace=?2 AND key=?3",
                params![scope.app_id, scope.namespace, key],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_sqlite_error)?
            .unwrap_or(0);
        let projected_total = current_total
            .checked_sub(previous_bytes)
            .and_then(|total| total.checked_add(key.len() as i64))
            .and_then(|total| total.checked_add(value_bytes as i64))
            .ok_or(PrivateSettingsBackendError::CorruptState)?;
        if projected_total < 0 || projected_total as u64 > scope.limits.total_limit() as u64 {
            return Err(PrivateSettingsBackendError::ResourceExhausted);
        }
        let revision = current_revision
            .checked_add(1)
            .ok_or(PrivateSettingsBackendError::ResourceExhausted)?;
        transaction
            .execute(
                "INSERT INTO private_settings(app_id,namespace,key,revision,value_json) \
                 VALUES(?1,?2,?3,?4,?5) \
                 ON CONFLICT(app_id,namespace,key) DO UPDATE SET \
                 revision=excluded.revision,value_json=excluded.value_json",
                params![scope.app_id, scope.namespace, key, revision, value_json],
            )
            .map_err(map_sqlite_error)?;
        transaction
            .execute(
                "INSERT INTO private_settings_receipts( \
                   app_id,namespace,request_id,app_instance,key,value_json,expected_revision,revision \
                 ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    scope.app_id,
                    scope.namespace,
                    request_id,
                    scope.app_instance,
                    key,
                    value_json,
                    expected_sql,
                    revision,
                ],
            )
            .map_err(map_sqlite_error)?;
        transaction
            .commit()
            .map_err(|_| PrivateSettingsBackendError::OutcomeUncertain)?;
        Ok(PrivateSettingsReceipt {
            request_id: request_id.to_owned(),
            app_instance: scope.app_instance.clone(),
            key: key.to_owned(),
            value: value.clone(),
            expected_revision,
            revision: revision as u64,
        })
    }

    fn lookup_receipt(
        &mut self,
        scope: &PrivateSettingsScope,
        request_id: &str,
    ) -> Result<Option<PrivateSettingsReceipt>, PrivateSettingsBackendError> {
        Self::validate_scope(scope)?;
        validate_sqlite_request_id(request_id)?;
        let row = self
            .connection
            .query_row(
                "SELECT app_instance,key,value_json,expected_revision,revision \
                 FROM private_settings_receipts \
                 WHERE app_id=?1 AND namespace=?2 AND request_id=?3",
                params![scope.app_id, scope.namespace, request_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sqlite_error)?;
        let Some((app_instance, key, value, expected_revision, revision)) = row else {
            return Ok(None);
        };
        if app_instance != scope.app_instance || !scope.instance_continuity_authorized {
            return Err(PrivateSettingsBackendError::OutcomeUncertain);
        }
        if expected_revision < 0 || revision <= 0 {
            return Err(PrivateSettingsBackendError::CorruptState);
        }
        let value = Self::read_value(value, scope.limits.max_value_bytes)?;
        Ok(Some(PrivateSettingsReceipt {
            request_id: request_id.to_owned(),
            app_instance,
            key,
            value,
            expected_revision: expected_revision as u64,
            revision: revision as u64,
        }))
    }
}

fn validate_settings_database(connection: &Connection) -> Result<(), PrivateSettingsBackendError> {
    let user_version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(map_sqlite_error)?;
    if user_version != SETTINGS_SQLITE_SCHEMA_VERSION {
        return Err(PrivateSettingsBackendError::CorruptState);
    }
    let integrity: String = connection
        .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
        .map_err(map_sqlite_error)?;
    if integrity != "ok" {
        return Err(PrivateSettingsBackendError::CorruptState);
    }
    let mut statement = connection
        .prepare(
            "SELECT type,name,sql FROM sqlite_master \
             WHERE name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .map_err(|_| PrivateSettingsBackendError::CorruptState)?;
    let entries = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })
        .map_err(map_sqlite_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_sqlite_error)?;
    if entries.len() != 2
        || !entries.iter().any(|(kind, name, sql)| {
            kind == "table"
                && name == "private_settings"
                && sql.as_deref().is_some_and(|sql| {
                    normalize_schema_sql(sql)
                        == normalize_schema_sql(SETTINGS_SQLITE_SETTINGS_TABLE)
                })
        })
        || !entries.iter().any(|(kind, name, sql)| {
            kind == "table"
                && name == "private_settings_receipts"
                && sql.as_deref().is_some_and(|sql| {
                    normalize_schema_sql(sql)
                        == normalize_schema_sql(SETTINGS_SQLITE_RECEIPTS_TABLE)
                })
        })
    {
        return Err(PrivateSettingsBackendError::CorruptState);
    }
    connection
        .prepare("SELECT app_id,namespace,key,revision,value_json FROM private_settings LIMIT 0")
        .map_err(|_| PrivateSettingsBackendError::CorruptState)?;
    connection
        .prepare(
            "SELECT app_id,namespace,request_id,app_instance,key,value_json, \
             expected_revision,revision FROM private_settings_receipts LIMIT 0",
        )
        .map_err(|_| PrivateSettingsBackendError::CorruptState)?;
    Ok(())
}

fn normalize_schema_sql(sql: &str) -> String {
    sql.chars()
        .filter(|character| !character.is_ascii_whitespace() && *character != ';')
        .flat_map(char::to_lowercase)
        .collect()
}

fn map_sqlite_error(error: rusqlite::Error) -> PrivateSettingsBackendError {
    match error {
        rusqlite::Error::SqliteFailure(code, _) => match code.code {
            ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase | ErrorCode::SchemaChanged => {
                PrivateSettingsBackendError::CorruptState
            }
            ErrorCode::DiskFull | ErrorCode::TooBig => {
                PrivateSettingsBackendError::ResourceExhausted
            }
            ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked => {
                PrivateSettingsBackendError::BackendUnavailable
            }
            ErrorCode::ConstraintViolation => PrivateSettingsBackendError::Conflict,
            _ => PrivateSettingsBackendError::BackendUnavailable,
        },
        rusqlite::Error::InvalidQuery | rusqlite::Error::FromSqlConversionFailure(..) => {
            PrivateSettingsBackendError::CorruptState
        }
        _ => PrivateSettingsBackendError::BackendUnavailable,
    }
}

fn valid_settings_identifier(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 256
        && bytes[0].is_ascii_alphanumeric()
        && bytes.iter().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'_' | b':' | b'/' | b'-')
        })
}

fn validate_sqlite_request_id(request_id: &str) -> Result<(), PrivateSettingsBackendError> {
    if request_id.len() == 64
        && request_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Ok(())
    } else {
        Err(PrivateSettingsBackendError::InvalidRequest)
    }
}

#[cfg(test)]
mod private_settings_dispatch_tests {
    use super::*;
    use ozmaos_session_contracts::{ManifestSettingsLimits, SessionSettingsScope};
    use serde_json::json;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct FakeSettingsBackend {
        values: BTreeMap<(String, String, String), PrivateSetting>,
        receipts: BTreeMap<(String, String, String), PrivateSettingsReceipt>,
        last_scope: Option<PrivateSettingsScope>,
        lookup_calls: usize,
        get_calls: usize,
        put_calls: usize,
        lose_next_put_reply: bool,
    }

    impl FakeSettingsBackend {
        fn value_key(scope: &PrivateSettingsScope, key: &str) -> (String, String, String) {
            (
                scope.app_id.clone(),
                scope.namespace.clone(),
                key.to_owned(),
            )
        }

        fn receipt_key(scope: &PrivateSettingsScope, request_id: &str) -> (String, String, String) {
            (
                scope.app_id.clone(),
                scope.namespace.clone(),
                request_id.to_owned(),
            )
        }
    }

    impl PrivateSettingsBackend for FakeSettingsBackend {
        fn get(
            &mut self,
            scope: &PrivateSettingsScope,
            key: &str,
        ) -> Result<PrivateSetting, PrivateSettingsBackendError> {
            self.get_calls += 1;
            self.last_scope = Some(scope.clone());
            self.values
                .get(&Self::value_key(scope, key))
                .cloned()
                .ok_or(PrivateSettingsBackendError::NotFound)
        }

        fn put(
            &mut self,
            scope: &PrivateSettingsScope,
            request_id: &str,
            key: &str,
            value: &Value,
            expected_revision: u64,
        ) -> Result<PrivateSettingsReceipt, PrivateSettingsBackendError> {
            self.put_calls += 1;
            self.last_scope = Some(scope.clone());
            if let Some(receipt) = self.receipts.get(&Self::receipt_key(scope, request_id)) {
                if receipt.app_instance != scope.app_instance {
                    return Err(PrivateSettingsBackendError::OutcomeUncertain);
                }
                if !receipt_matches_request(receipt, request_id, key, value, expected_revision) {
                    return Err(PrivateSettingsBackendError::Conflict);
                }
                return Ok(receipt.clone());
            }
            let value_key = Self::value_key(scope, key);
            let current_revision = self
                .values
                .get(&value_key)
                .map_or(0, |setting| setting.revision);
            if current_revision != expected_revision {
                return Err(PrivateSettingsBackendError::Conflict);
            }
            let receipt = PrivateSettingsReceipt {
                request_id: request_id.to_owned(),
                app_instance: scope.app_instance.clone(),
                key: key.to_owned(),
                value: value.clone(),
                expected_revision,
                revision: current_revision + 1,
            };
            self.values.insert(
                value_key,
                PrivateSetting {
                    revision: receipt.revision,
                    value: value.clone(),
                },
            );
            self.receipts
                .insert(Self::receipt_key(scope, request_id), receipt.clone());
            if self.lose_next_put_reply {
                self.lose_next_put_reply = false;
                return Err(PrivateSettingsBackendError::OutcomeUncertain);
            }
            Ok(receipt)
        }

        fn lookup_receipt(
            &mut self,
            scope: &PrivateSettingsScope,
            request_id: &str,
        ) -> Result<Option<PrivateSettingsReceipt>, PrivateSettingsBackendError> {
            self.lookup_calls += 1;
            self.last_scope = Some(scope.clone());
            Ok(self
                .receipts
                .get(&Self::receipt_key(scope, request_id))
                .cloned())
        }
    }

    fn session(
        app_instance: &str,
        capability: bool,
        continuity: bool,
        max_value: usize,
    ) -> AuthorizedWindowsSession {
        AuthorizedWindowsSession {
            context: AppSessionContext {
                app_instance: app_instance.into(),
                session: "session-test-1".into(),
                owner: "owner-test".into(),
                artifact_sha256: None,
                session_log_limits: None,
                settings: Some(SessionSettingsScope {
                    app_id: "org.ozma.test-app".into(),
                    namespace: "org.ozma.test-app.private".into(),
                    limits: ManifestSettingsLimits {
                        max_value_bytes: max_value,
                        max_total_bytes: Some(128),
                    },
                    instance_continuity_authorized: continuity,
                }),
            },
            granted_capabilities: if capability {
                BTreeSet::from([PRIVATE_SETTINGS_CAPABILITY.to_owned()])
            } else {
                BTreeSet::new()
            },
            allowed_operations: BTreeSet::from([5, 6]),
            allowed_workload_artifact_digests: BTreeSet::new(),
            validated_peer: None,
        }
    }

    fn request_id() -> &'static str {
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }

    #[test]
    fn scope_comes_from_authorized_session_not_request_payload() {
        let authorized = session("app-instance-9", true, true, 32);
        let mut backend = FakeSettingsBackend::default();
        let scope = PrivateSettingsScope {
            app_id: "org.ozma.test-app".into(),
            namespace: "org.ozma.test-app.private".into(),
            app_instance: "app-instance-9".into(),
            limits: ManifestSettingsLimits {
                max_value_bytes: 32,
                max_total_bytes: Some(128),
            },
            instance_continuity_authorized: true,
        };
        backend.values.insert(
            FakeSettingsBackend::value_key(&scope, "theme"),
            PrivateSetting {
                revision: 4,
                value: json!("dark"),
            },
        );
        let result = dispatch_private_settings(
            &authorized,
            request_id(),
            5,
            &json!({"key":"theme"}),
            &mut backend,
        )
        .unwrap();
        assert_eq!(result, json!({"revision":4,"value":"dark"}));
        assert_eq!(backend.last_scope, Some(scope));

        let result = dispatch_private_settings(
            &authorized,
            request_id(),
            5,
            &json!({"key":"theme","namespace":"attacker.selected"}),
            &mut backend,
        );
        assert_eq!(result, Err(PipeBrokerFault::InvalidRequest));
        assert_eq!(backend.get_calls, 1, "invalid scope caused no backend read");
    }

    #[test]
    fn capability_denial_precedes_backend_effects() {
        let unauthorized = session("app-instance-9", false, true, 32);
        let mut backend = FakeSettingsBackend::default();
        let result = dispatch_private_settings(
            &unauthorized,
            request_id(),
            6,
            &json!({"key":"theme","value":"dark","expected_revision":0}),
            &mut backend,
        );
        assert_eq!(result, Err(PipeBrokerFault::Denied));
        assert_eq!(
            backend.lookup_calls + backend.put_calls + backend.get_calls,
            0
        );
    }

    #[test]
    fn operation_denial_precedes_backend_effects() {
        let mut unauthorized = session("app-instance-9", true, true, 32);
        unauthorized.allowed_operations.remove(&5);
        let mut backend = FakeSettingsBackend::default();
        let result = dispatch_private_settings(
            &unauthorized,
            request_id(),
            5,
            &json!({"key":"theme"}),
            &mut backend,
        );
        assert_eq!(result, Err(PipeBrokerFault::Denied));
        assert_eq!(
            backend.lookup_calls + backend.put_calls + backend.get_calls,
            0
        );
    }

    #[test]
    fn value_bounds_are_checked_before_receipt_lookup_or_put() {
        let authorized = session("app-instance-9", true, true, 3);
        let mut backend = FakeSettingsBackend::default();
        let result = dispatch_private_settings(
            &authorized,
            request_id(),
            6,
            &json!({"key":"theme","value":"long","expected_revision":0}),
            &mut backend,
        );
        assert_eq!(result, Err(PipeBrokerFault::ResourceExhausted));
        assert_eq!(backend.lookup_calls + backend.put_calls, 0);

        let mut backend = FakeSettingsBackend::default();
        let scope = PrivateSettingsScope {
            app_id: "org.ozma.test-app".into(),
            namespace: "org.ozma.test-app.private".into(),
            app_instance: "app-instance-9".into(),
            limits: ManifestSettingsLimits {
                max_value_bytes: 3,
                max_total_bytes: Some(128),
            },
            instance_continuity_authorized: true,
        };
        backend.values.insert(
            FakeSettingsBackend::value_key(&scope, "theme"),
            PrivateSetting {
                revision: 1,
                value: json!("long"),
            },
        );
        let result = dispatch_private_settings(
            &authorized,
            request_id(),
            5,
            &json!({"key":"theme"}),
            &mut backend,
        );
        assert_eq!(result, Err(PipeBrokerFault::ResourceExhausted));
    }

    #[test]
    fn put_scope_fields_are_rejected_before_backend_access() {
        let authorized = session("app-instance-9", true, true, 32);
        let mut backend = FakeSettingsBackend::default();
        let result = dispatch_private_settings(
            &authorized,
            request_id(),
            6,
            &json!({
                "key":"theme",
                "value":"dark",
                "expected_revision":0,
                "namespace":"attacker.selected"
            }),
            &mut backend,
        );
        assert_eq!(result, Err(PipeBrokerFault::InvalidRequest));
        assert_eq!(backend.lookup_calls + backend.put_calls, 0);
    }

    #[test]
    fn lost_reply_is_recovered_by_atomic_provider_replay() {
        let authorized = session("app-instance-9", true, true, 32);
        let mut backend = FakeSettingsBackend {
            lose_next_put_reply: true,
            ..FakeSettingsBackend::default()
        };
        let payload = json!({"key":"theme","value":"dark","expected_revision":0});
        let first = dispatch_private_settings(&authorized, request_id(), 6, &payload, &mut backend);
        assert_eq!(first, Err(PipeBrokerFault::Uncertain));
        assert_eq!(backend.put_calls, 1);
        let replay =
            dispatch_private_settings(&authorized, request_id(), 6, &payload, &mut backend)
                .unwrap();
        assert_eq!(replay, json!({"request_id":request_id(),"revision":1}));
        assert_eq!(backend.put_calls, 2, "provider handles replay atomically");
        assert_eq!(backend.lookup_calls, 0);

        let changed = dispatch_private_settings(
            &authorized,
            request_id(),
            6,
            &json!({"key":"theme","value":"light","expected_revision":0}),
            &mut backend,
        );
        assert_eq!(changed, Err(PipeBrokerFault::Conflict));
        assert_eq!(backend.put_calls, 3);
    }

    #[test]
    fn receipt_continuity_does_not_cross_app_instances() {
        let original = session("app-instance-original", true, true, 32);
        let mut backend = FakeSettingsBackend::default();
        let payload = json!({"key":"theme","value":"dark","expected_revision":0});
        dispatch_private_settings(&original, request_id(), 6, &payload, &mut backend).unwrap();
        let another_instance = session("app-instance-new", true, true, 32);
        let replay =
            dispatch_private_settings(&another_instance, request_id(), 6, &payload, &mut backend);
        assert_eq!(replay, Err(PipeBrokerFault::Uncertain));
        assert_eq!(
            backend.put_calls, 2,
            "provider checked the cross-instance replay without committing a new write"
        );
    }

    #[derive(Default)]
    struct CoreBridgeSpy {
        request_calls: usize,
        dispatch_calls: usize,
    }

    impl CanonicalRuntimeBridge for CoreBridgeSpy {
        type RuntimeContext = String;
        type BrokerRequest = (u32, Value);

        fn context_for(
            &mut self,
            session: &AuthorizedWindowsSession,
        ) -> Result<Self::RuntimeContext, PipeBrokerFault> {
            Ok(session.context.owner.clone())
        }

        fn request_for(
            &mut self,
            _context: &Self::RuntimeContext,
            _request_id: &str,
            operation: u32,
            payload: &Value,
            _deadline: Instant,
        ) -> Result<Self::BrokerRequest, PipeBrokerFault> {
            self.request_calls += 1;
            Ok((operation, payload.clone()))
        }

        fn dispatch(
            &mut self,
            context: &Self::RuntimeContext,
            request: &Self::BrokerRequest,
            _deadline: Instant,
        ) -> Result<Value, PipeBrokerFault> {
            self.dispatch_calls += 1;
            Ok(json!({"owner": context, "operation": request.0, "payload": request.1}))
        }
    }

    #[test]
    fn core_runtime_dispatch_keeps_authorized_context_and_request_values() {
        let authorized = session("app-instance-9", true, true, 32);
        let mut bridge = CoreBridgeSpy::default();
        let deadline = Instant::now() + Duration::from_secs(1);
        let response = dispatch_core_runtime_bridge(
            &mut bridge,
            &authorized,
            request_id(),
            37,
            &json!({"limit":10}),
            deadline,
        )
        .unwrap();

        assert_eq!(
            response,
            json!({
                "owner":"owner-test",
                "operation":37,
                "payload":{"limit":10}
            })
        );
        assert_eq!(bridge.request_calls, 1);
        assert_eq!(bridge.dispatch_calls, 1);
    }

    #[test]
    fn settings_aware_bridge_routes_settings_to_host_and_other_ops_to_core() {
        let authorized = session("app-instance-9", true, true, 32);
        let scope = PrivateSettingsScope {
            app_id: "org.ozma.test-app".into(),
            namespace: "org.ozma.test-app.private".into(),
            app_instance: "app-instance-9".into(),
            limits: ManifestSettingsLimits {
                max_value_bytes: 32,
                max_total_bytes: Some(128),
            },
            instance_continuity_authorized: true,
        };
        let mut backend = FakeSettingsBackend::default();
        backend.values.insert(
            FakeSettingsBackend::value_key(&scope, "theme"),
            PrivateSetting {
                revision: 3,
                value: json!("dark"),
            },
        );
        let mut bridge = SettingsAwareRuntimeBridge::new(CoreBridgeSpy::default(), backend);
        let context = bridge.context_for(&authorized).unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);

        let settings_request = bridge
            .request_for(&context, request_id(), 5, &json!({"key":"theme"}), deadline)
            .unwrap();
        assert_eq!(
            bridge.dispatch(&context, &settings_request, deadline),
            Ok(json!({"revision":3,"value":"dark"}))
        );
        assert_eq!(bridge.core().request_calls, 0);
        assert_eq!(bridge.settings().get_calls, 1);
        assert_eq!(bridge.settings().last_scope, Some(scope));

        let core_request = bridge
            .request_for(&context, request_id(), 1, &json!({"health":true}), deadline)
            .unwrap();
        assert_eq!(
            bridge.dispatch(&context, &core_request, deadline),
            Ok(json!({"owner":"owner-test","operation":1,"payload":{"health":true}}))
        );
        assert_eq!(bridge.core().request_calls, 1);
        assert_eq!(bridge.core().dispatch_calls, 1);
        assert_eq!(bridge.settings().get_calls, 1);
    }
}

#[cfg(test)]
mod sqlite_private_settings_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use ozmaos_session_contracts::{ManifestSettingsLimits, SessionSettingsScope};
    use serde_json::json;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::mpsc::{self, SyncSender};
    use std::thread;

    static NEXT_DATABASE: AtomicU64 = AtomicU64::new(0);
    static ACL_DIAGNOSTIC_PRINTED: AtomicBool = AtomicBool::new(false);

    fn test_fixture_directory(prefix: &str) -> PathBuf {
        let test_root = std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .expect("Windows test account must provide USERPROFILE for fixtures");
        assert!(
            test_root.is_absolute(),
            "USERPROFILE must be an absolute path: {}",
            test_root.display()
        );
        let sequence = NEXT_DATABASE.fetch_add(1, Ordering::Relaxed);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock must be after Unix epoch")
            .as_nanos();
        test_root.join(format!(
            "{prefix}-{}-{sequence}-{nonce}",
            std::process::id()
        ))
    }

    fn secure_test_directory(path: &Path) {
        let user_sid = process_user_sid(unsafe { GetCurrentProcess() }).unwrap();
        let mut user_sid_string = null_mut();
        assert_ne!(
            unsafe {
                ConvertSidToStringSidW(user_sid.as_ptr().cast_mut().cast(), &mut user_sid_string)
            },
            0
        );
        let user_sid_string_allocation = SecurityDescriptorAllocation(user_sid_string.cast());
        let sid_length = unsafe {
            (0..MAX_SID_BYTES)
                .position(|index| *user_sid_string.add(index) == 0)
                .expect("SID string is NUL terminated")
        };
        let sid =
            String::from_utf16(unsafe { std::slice::from_raw_parts(user_sid_string, sid_length) })
                .unwrap();
        let sddl = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{sid})");
        let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut descriptor = null_mut();
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl_wide.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    null_mut(),
                )
            },
            0
        );
        let _descriptor = SecurityDescriptorAllocation(descriptor);
        let mut present = 0;
        let mut dacl = null_mut();
        let mut defaulted = 0;
        assert_ne!(
            unsafe {
                GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted)
            },
            0
        );
        assert_ne!(present, 0);
        assert!(!dacl.is_null());
        let path_wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let status = unsafe {
            SetNamedSecurityInfoW(
                path_wide.as_ptr(),
                SE_FILE_OBJECT,
                windows_sys::Win32::Security::DACL_SECURITY_INFORMATION
                    | windows_sys::Win32::Security::PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        assert_eq!(status, 0, "SetNamedSecurityInfoW failed: {status}");
        drop(user_sid_string_allocation);
    }

    struct TestDatabase(PathBuf);

    impl TestDatabase {
        fn new() -> Self {
            let directory = test_fixture_directory(".ozmaos-private-settings-test");
            fs::create_dir(&directory).expect("create private settings fixture directory");
            secure_test_directory(&directory);
            Self(directory.join("settings.sqlite"))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let path = test_fixture_directory(".ozmaos-private-settings-dir-test");
            fs::create_dir(&path).expect("create private settings fixture directory");
            secure_test_directory(&path);
            if std::env::var_os("OZMAOS_WINDOWS_ACL_DIAGNOSTICS").is_some()
                && !ACL_DIAGNOSTIC_PRINTED.swap(true, Ordering::AcqRel)
            {
                eprintln!(
                    "fixture ACL diagnostic path={}\n{}",
                    path.display(),
                    settings_object_acl_diagnostic(&path)
                );
            }
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn current_process_catalog_entry(session: AuthorizedWindowsSession) -> SignedCatalogEntry {
        let process = unsafe { GetCurrentProcess() };
        let image_path = process_image_path(process)
            .unwrap()
            .into_string()
            .expect("test executable path must be representable as Unicode");
        SignedCatalogEntry {
            process_id: std::process::id(),
            process_created_filetime: process_creation_time(process).unwrap(),
            token_user_sid_hex: hex_encode(&process_user_sid(process).unwrap()),
            executable_path: image_path,
            context: session.context,
            granted_capabilities: session.granted_capabilities.into_iter().collect(),
            allowed_operations: session.allowed_operations.into_iter().collect(),
            allowed_workload_artifact_digests: session
                .allowed_workload_artifact_digests
                .into_iter()
                .collect(),
        }
    }

    fn signed_test_catalog_authority(
        entry: SignedCatalogEntry,
    ) -> (SignedCatalogSessionAuthority, TestDirectory) {
        signed_test_catalog_authority_with_entries(vec![entry])
    }

    fn signed_test_catalog_authority_with_entries(
        entries: Vec<SignedCatalogEntry>,
    ) -> (SignedCatalogSessionAuthority, TestDirectory) {
        // This deterministic private key is test-only. It exercises signature
        // verification and exact peer binding, not production catalog custody
        // or launch lifecycle.
        let directory = TestDirectory::new();
        let payload = SignedCatalogPayload {
            revision: "test-catalog-development-only".into(),
            entries,
        };
        let signing_key = SigningKey::from_bytes(&[0x5a; 32]);
        let signature = signing_key.sign(&serde_json::to_vec(&payload).unwrap());
        let envelope = SignedCatalogEnvelope {
            format: 1,
            payload,
            signature_hex: hex_encode(&signature.to_bytes()),
        };
        let catalog_path = directory.path().join("signed-catalog.json");
        fs::write(&catalog_path, serde_json::to_vec(&envelope).unwrap()).unwrap();
        let authority = SignedCatalogSessionAuthority::from_signed_file(
            catalog_path,
            signing_key.verifying_key(),
        )
        .expect("test-signed catalog should verify");
        (authority, directory)
    }

    fn seeded_file_entry_provider() -> DevelopmentSqliteFileEntryReadProvider {
        let provider = DevelopmentSqliteFileEntryReadProvider::in_memory().unwrap();
        let connection = provider.connection.lock().unwrap();
        connection
            .execute_batch(
                "PRAGMA query_only=OFF;
                 BEGIN;
                 INSERT INTO revisions(revision,owner,item,digest,payload) VALUES
                   (1,'owner-sqlite-test','image','image-v1',x'01'),
                   (2,'owner-sqlite-test','doc','doc-v1',x'02'),
                   (3,'owner-other-test','secret','secret-v1',x'03');
                 INSERT INTO heads(owner,item,revision) VALUES
                   ('owner-sqlite-test','image',1),
                   ('owner-sqlite-test','doc',2),
                   ('owner-other-test','secret',3);
                 INSERT INTO file_entries(entry_id,owner,path,item) VALUES
                   (1,'owner-sqlite-test','/tree/alpha.png','image'),
                   (2,'owner-sqlite-test','/tree/zeta.txt','doc'),
                   (3,'owner-other-test','/tree/private.txt','secret');
                 INSERT INTO file_entry_changes(
                   owner,sequence,kind,entry_id,old_path,path,item,item_revision
                 ) VALUES
                   ('owner-sqlite-test',1,'created',1,NULL,'/tree/alpha.png','image',1),
                   ('owner-sqlite-test',2,'created',2,NULL,'/tree/zeta.txt','doc',2),
                   ('owner-other-test',1,'created',3,NULL,'/tree/private.txt','secret',3);
                 COMMIT;
                 PRAGMA query_only=ON;",
            )
            .unwrap();
        drop(connection);
        provider
    }

    fn authorized_file_entry_mutation_request(
        session: &AuthorizedWindowsSession,
        request_id: &str,
        operation: Operation,
        payload: Value,
    ) -> (AuthorizedRequestContext<AppSessionContext>, BrokerRequest) {
        let request = BrokerRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: request_id.to_owned(),
            operation,
            payload: StrictJson(payload),
        };
        let context = AuthorizedRequestContext::authorize(
            session.context.clone(),
            &request,
            [Operation::OzmaFsEntryCreate, Operation::OzmaFsEntryMove],
            [ozmaos_core_runtime_services::ITEM_PUT_CAPABILITY.to_owned()],
        )
        .unwrap();
        (context, request)
    }

    #[test]
    fn authorized_file_entry_mutations_commit_exact_owner_scoped_receipts() {
        let directory = TestDirectory::new();
        let database = directory.path().join("file-entry-mutations.sqlite");
        let mut provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        provider
            .seed_file_entry("owner-sqlite-test", "/tree/source", "image", b"image-v1")
            .unwrap();
        provider
            .seed_file_entry(
                "owner-other-test",
                "/private/source",
                "foreign-image",
                b"foreign-v1",
            )
            .unwrap();

        let mut authorized = session("app-instance-file-entry-mutations", true);
        // Mutation needs fs.write; it does not inherit the read grant.
        authorized.granted_capabilities =
            BTreeSet::from([ozmaos_core_runtime_services::ITEM_PUT_CAPABILITY.to_owned()]);
        authorized.allowed_operations = BTreeSet::from([46, 47]);
        let create_id = request_id('a');
        let (context, create) = authorized_file_entry_mutation_request(
            &authorized,
            &create_id,
            Operation::OzmaFsEntryCreate,
            json!({"item":"image","path":"/tree/created","replace":false}),
        );
        let mut handler =
            ozmaos_core_runtime_services::CoreFileEntryMutationHandler::new(provider.clone());
        let first = handler.handle(&context, &create).unwrap();
        assert_eq!(first["path"], "/tree/created");
        let replay = handler.handle(&context, &create).unwrap();
        assert_eq!(replay, first);

        let (changed_context, changed_body) = authorized_file_entry_mutation_request(
            &authorized,
            &create_id,
            Operation::OzmaFsEntryCreate,
            json!({"item":"image","path":"/tree/changed","replace":false}),
        );
        assert_eq!(
            handler.handle(&changed_context, &changed_body),
            Err(PipeBrokerFault::Conflict)
        );

        let move_id = request_id('b');
        let (move_context, move_request) = authorized_file_entry_mutation_request(
            &authorized,
            &move_id,
            Operation::OzmaFsEntryMove,
            json!({"from":"/tree/created","to":"/tree/moved","replace":false}),
        );
        let moved = handler.handle(&move_context, &move_request).unwrap();
        assert_eq!(moved["path"], "/tree/moved");
        assert_eq!(handler.handle(&move_context, &move_request).unwrap(), moved);
        drop(handler);
        drop(provider);

        let mut reopened = SqliteFileEntryReadProvider::open(&database).unwrap();
        let mut reopened_handler =
            ozmaos_core_runtime_services::CoreFileEntryMutationHandler::new(reopened.clone());
        assert_eq!(reopened_handler.handle(&context, &create).unwrap(), first);
        assert_eq!(
            reopened_handler
                .handle(&move_context, &move_request)
                .unwrap(),
            moved
        );
        let foreign_body = FileEntryCreateRequest {
            item: "foreign-image".into(),
            path: "/tree/created".into(),
            replace: false,
        };
        let foreign_create = FileEntryMutationProvider::create(
            &mut reopened,
            "owner-other-test",
            &create_id,
            &foreign_body,
        )
        .unwrap();
        assert_eq!(foreign_create.item, "foreign-image");
        assert_eq!(foreign_create.path, "/tree/created");
        assert_eq!(
            FileEntryMutationProvider::create(
                &mut reopened,
                "owner-other-test",
                &create_id,
                &foreign_body,
            )
            .unwrap(),
            foreign_create,
            "the request ID is scoped to the owner"
        );
        assert_eq!(
            FileEntryReadProvider::lookup(&mut reopened, "owner-sqlite-test", "/tree/moved")
                .unwrap()
                .item,
            "image"
        );
        assert_eq!(
            FileEntryReadProvider::lookup(&mut reopened, "owner-other-test", "/tree/created")
                .unwrap()
                .item,
            "foreign-image"
        );
        let feed =
            FileEntryReadProvider::feed(&mut reopened, "owner-sqlite-test", None, 16).unwrap();
        assert_eq!(
            feed.entries.len(),
            3,
            "seed, create, and move each emit once"
        );
        assert_eq!(feed.entries[1].path, "/tree/created");
        assert_eq!(feed.entries[2].path, "/tree/moved");

        let denied_request = BrokerRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: request_id('c'),
            operation: Operation::OzmaFsEntryCreate,
            payload: StrictJson(json!({"item":"image","path":"/tree/denied","replace":false})),
        };
        let denied_context = AuthorizedRequestContext::authorize(
            authorized.context.clone(),
            &denied_request,
            [Operation::OzmaFsEntryCreate],
            std::iter::empty::<String>(),
        )
        .unwrap();
        assert_eq!(
            reopened_handler.handle(&denied_context, &denied_request),
            Err(PipeBrokerFault::Denied)
        );
    }

    #[test]
    fn file_entry_snapshot_matches_shared_vector_after_reopen() {
        let vector: Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/file-entry-snapshot-v1.json"
        ))
        .unwrap();
        assert_eq!(vector["vector_version"], 1);
        let owner = vector["scope"]["owner"].as_str().unwrap();
        let other_owner = vector["scope"]["other_owner"].as_str().unwrap();
        let limit = vector["page_limit"].as_u64().unwrap() as usize;
        let decode = |value: &Value| {
            let hex = value.as_str().unwrap();
            hex.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let project = |entries: &[FileEntry]| {
            entries
                .iter()
                .map(|entry| (entry.path.clone(), entry.item.clone(), entry.item_revision))
                .collect::<Vec<_>>()
        };
        let expected_alice = vector["expected"]["alice_pages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                (
                    entry["path"].as_str().unwrap().to_owned(),
                    entry["item"].as_str().unwrap().to_owned(),
                    entry["revision"].as_u64().unwrap(),
                )
            })
            .collect::<Vec<_>>();
        let directory = TestDirectory::new();
        let database = directory.path().join("entry-snapshot-vector.sqlite");
        let mut provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        for seed in vector["seeds"].as_array().unwrap() {
            provider
                .seed_file_entry(
                    seed["owner"].as_str().unwrap(),
                    seed["path"].as_str().unwrap(),
                    seed["item"].as_str().unwrap(),
                    &decode(&seed["payload_hex"]),
                )
                .unwrap();
        }

        let first = provider.snapshot(owner, None, limit).unwrap();
        assert_eq!(project(&first.entries), expected_alice[..1]);
        let cursor = first.next.unwrap();
        assert_eq!(
            project(
                &provider
                    .snapshot(owner, Some(&cursor), limit)
                    .unwrap()
                    .entries
            ),
            expected_alice[1..]
        );
        assert!(matches!(
            provider.snapshot(other_owner, Some(&cursor), limit),
            Err(PipeBrokerFault::InvalidRequest)
        ));
        let expected_bob = vector["expected"]["bob_paths"]
            .as_array()
            .unwrap()
            .iter()
            .map(|path| path.as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            provider
                .snapshot(other_owner, None, 8)
                .unwrap()
                .entries
                .iter()
                .map(|entry| entry.path.clone())
                .collect::<Vec<_>>(),
            expected_bob
        );
        drop(provider);

        let mut provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        assert_eq!(
            project(
                &provider
                    .snapshot(owner, Some(&cursor), limit)
                    .unwrap()
                    .entries
            ),
            expected_alice[1..]
        );
        let update = &vector["update"];
        let receipt = ItemStoreProvider::put(
            &mut provider,
            update["owner"].as_str().unwrap(),
            update["item"].as_str().unwrap(),
            update["request_id"].as_str().unwrap(),
            update["expected_revision"].as_u64().unwrap(),
            &decode(&update["payload_hex"]),
        )
        .unwrap();
        assert_eq!(receipt.revision, Some(update["revision"].as_u64().unwrap()));
        assert!(matches!(
            provider.snapshot(owner, Some(&cursor), limit),
            Err(PipeBrokerFault::InvalidRequest)
        ));
        assert_eq!(
            provider.snapshot(owner, None, 8).unwrap().entries[1].item_revision,
            update["revision"].as_u64().unwrap()
        );
    }

    #[test]
    fn windows_item_store_matches_shared_storage_vector_across_reopen() {
        let vector: Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/storage-provider-v1.json"
        ))
        .unwrap();
        assert_eq!(vector["vector_version"], 1);
        assert_eq!(vector["process_reopen_before_replay"], true);
        let owner = vector["scope"]["owner"].as_str().unwrap();
        let item = vector["scope"]["item"].as_str().unwrap();
        let decode = |value: &Value| {
            let hex = value.as_str().unwrap();
            assert_eq!(hex.len() % 2, 0);
            hex.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let directory = TestDirectory::new();
        let database = directory.path().join("storage-vector.sqlite");
        let mut provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        assert!(matches!(
            provider.get(owner, item, None),
            Err(PipeBrokerFault::NotFound)
        ));

        let put = &vector["put"];
        let payload = decode(&put["payload_hex"]);
        let committed = provider
            .put(
                owner,
                item,
                put["request_id"].as_str().unwrap(),
                put["expected_revision"].as_u64().unwrap(),
                &payload,
            )
            .unwrap();
        assert_eq!(put["outcome"], "committed");
        assert_eq!(committed.outcome, ItemPutOutcome::Committed);
        assert_eq!(committed.revision, Some(put["revision"].as_u64().unwrap()));
        let stored = provider.get(owner, item, None).unwrap();
        assert_eq!(stored.revision, put["revision"].as_u64().unwrap());
        assert_eq!(stored.digest, put["sha256"].as_str().unwrap());
        assert_eq!(
            format!("{:x}", Sha256::digest(&stored.bytes)),
            stored.digest
        );
        assert_eq!(stored.bytes, payload);
        drop(provider);

        let replay = &vector["replay"];
        let stale = &vector["stale_put"];
        let mut reopened = SqliteFileEntryReadProvider::open(&database).unwrap();
        assert_eq!(reopened.get(owner, item, None).unwrap().bytes, payload);
        let replayed = reopened
            .put(
                owner,
                item,
                replay["request_id"].as_str().unwrap(),
                replay["expected_revision"].as_u64().unwrap(),
                &decode(&replay["payload_hex"]),
            )
            .unwrap();
        assert_eq!(replay["outcome"], "committed");
        assert_eq!(replayed, committed);
        assert_eq!(
            replayed.revision,
            Some(replay["revision"].as_u64().unwrap())
        );
        assert_eq!(
            reopened.get(owner, item, None).unwrap().digest,
            replay["sha256"].as_str().unwrap()
        );

        let stale_receipt = reopened
            .put(
                owner,
                item,
                stale["request_id"].as_str().unwrap(),
                stale["expected_revision"].as_u64().unwrap(),
                &decode(&stale["payload_hex"]),
            )
            .unwrap();
        assert_eq!(stale["outcome"], "conflict");
        assert_eq!(stale_receipt.revision, None);
        assert_eq!(
            stale_receipt.outcome,
            ItemPutOutcome::Conflict {
                current_revision: stale["current_revision"].as_u64().unwrap()
            }
        );
        drop(reopened);

        let mut reopened = SqliteFileEntryReadProvider::open(&database).unwrap();
        let unchanged = reopened.get(owner, item, None).unwrap();
        assert_eq!(
            unchanged.revision,
            stale["current_revision"].as_u64().unwrap()
        );
        assert_eq!(unchanged.digest, put["sha256"].as_str().unwrap());
        assert_eq!(unchanged.bytes, payload);
    }

    #[test]
    fn windows_storage_provider_rejects_changed_request_id_body_after_reopen() {
        let vector: Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/storage-request-id-conflict-v1.json"
        ))
        .unwrap();
        assert_eq!(vector["vector_version"], 1);
        assert_eq!(vector["process_reopen_before_conflict"], true);
        let owner = vector["scope"]["owner"].as_str().unwrap();
        let item = vector["scope"]["item"].as_str().unwrap();
        let committed = &vector["commit"];
        let conflict = &vector["changed_replay"];
        let decode = |value: &Value| {
            value
                .as_str()
                .unwrap()
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let directory = TestDirectory::new();
        let database = directory.path().join("request-id-conflict.sqlite");
        let mut provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        let receipt = provider
            .put(
                owner,
                item,
                committed["request_id"].as_str().unwrap(),
                committed["expected_revision"].as_u64().unwrap(),
                &decode(&committed["payload_hex"]),
            )
            .unwrap();
        assert_eq!(receipt.outcome, ItemPutOutcome::Committed);
        assert_eq!(
            receipt.revision,
            Some(committed["revision"].as_u64().unwrap())
        );
        drop(provider);

        let mut reopened = SqliteFileEntryReadProvider::open(&database).unwrap();
        assert_eq!(
            reopened.put(
                owner,
                item,
                conflict["request_id"].as_str().unwrap(),
                conflict["expected_revision"].as_u64().unwrap(),
                &decode(&conflict["payload_hex"]),
            ),
            Err(PipeBrokerFault::Conflict)
        );
        assert_eq!(conflict["outcome"], "request_id_conflict");
        let stored = reopened.get(owner, item, None).unwrap();
        assert_eq!(
            stored.revision,
            vector["expected_state"]["revision"].as_u64().unwrap()
        );
        assert_eq!(
            stored.digest,
            vector["expected_state"]["sha256"].as_str().unwrap()
        );
        assert_eq!(
            stored.bytes,
            decode(&vector["expected_state"]["payload_hex"])
        );
        drop(reopened);

        let mut reopened = SqliteFileEntryReadProvider::open(&database).unwrap();
        let unchanged = reopened.get(owner, item, None).unwrap();
        assert_eq!(unchanged.revision, committed["revision"]);
        assert_eq!(unchanged.digest, committed["sha256"]);
        assert_eq!(unchanged.bytes, decode(&committed["payload_hex"]));
    }

    #[test]
    fn file_entry_feed_matches_shared_vector_after_reopen() {
        let vector: Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/file-entry-feed-v1.json"
        ))
        .unwrap();
        assert_eq!(vector["vector_version"], 1);
        let owner = vector["scope"]["owner"].as_str().unwrap();
        let other_owner = vector["scope"]["other_owner"].as_str().unwrap();
        let limit = vector["page_limit"].as_u64().unwrap() as usize;
        let decode = |value: &Value| {
            value
                .as_str()
                .unwrap()
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let project = |entries: &[FileEntryChange]| {
            entries
                .iter()
                .map(|entry| {
                    json!({
                        "sequence":entry.sequence,
                        "kind":serde_json::to_value(entry.kind).unwrap(),
                        "old_path":entry.old_path,
                        "path":entry.path,
                        "item":entry.item,
                        "item_revision":entry.item_revision,
                        "replaced":entry.replaced_entry_id.is_some()
                    })
                })
                .collect::<Vec<_>>()
        };
        let expected_alice = vector["expected"]["alice_changes"]
            .as_array()
            .unwrap()
            .clone();
        let expected_bob = vector["expected"]["bob_changes"]
            .as_array()
            .unwrap()
            .clone();
        let directory = TestDirectory::new();
        let database = directory.path().join("entry-feed-vector.sqlite");
        let mut provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        for seed in vector["seeds"].as_array().unwrap() {
            provider
                .seed_file_entry(
                    seed["owner"].as_str().unwrap(),
                    seed["path"].as_str().unwrap(),
                    seed["item"].as_str().unwrap(),
                    &decode(&seed["payload_hex"]),
                )
                .unwrap();
        }

        let first = FileEntryReadProvider::feed(&mut provider, owner, None, limit).unwrap();
        assert_eq!(first.watermark, vector["expected"]["alice_watermark"]);
        assert_eq!(project(&first.entries), expected_alice[..1]);
        let cursor = first.next.unwrap();
        assert_eq!(
            FileEntryReadProvider::feed(&mut provider, other_owner, None, 8)
                .unwrap()
                .watermark,
            vector["expected"]["bob_watermark"]
        );
        assert_eq!(
            project(
                &FileEntryReadProvider::feed(&mut provider, other_owner, None, 8)
                    .unwrap()
                    .entries
            ),
            expected_bob
        );
        assert!(matches!(
            FileEntryReadProvider::feed(&mut provider, other_owner, Some(&cursor), limit),
            Err(PipeBrokerFault::InvalidRequest)
        ));
        drop(provider);

        let mut provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        let second =
            FileEntryReadProvider::feed(&mut provider, owner, Some(&cursor), limit).unwrap();
        assert_eq!(project(&second.entries), expected_alice[1..]);
        assert!(second.next.is_none());
        let mutation = &vector["graph_mutation"];
        provider
            .seed_file_entry(
                mutation["owner"].as_str().unwrap(),
                mutation["path"].as_str().unwrap(),
                mutation["item"].as_str().unwrap(),
                &decode(&mutation["payload_hex"]),
            )
            .unwrap();
        assert!(matches!(
            FileEntryReadProvider::feed(&mut provider, owner, Some(&cursor), limit),
            Err(PipeBrokerFault::InvalidRequest)
        ));
    }

    #[test]
    fn durable_file_entry_sqlite_reopens_and_denies_stale_or_foreign_cursors() {
        let directory = TestDirectory::new();
        let database = directory.path().join("file-entries.sqlite");
        let mut provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        provider
            .seed_file_entry("alice", "/docs/a", "a", b"a1")
            .unwrap();
        provider
            .seed_file_entry("alice", "/docs/b", "b", b"b1")
            .unwrap();
        provider
            .seed_file_entry("bob", "/docs/private", "private", b"secret")
            .unwrap();
        let committed = provider
            .put("alice", "put-item", "put-once", 0, b"payload")
            .unwrap();
        assert_eq!(committed.outcome, ItemPutOutcome::Committed);
        assert_eq!(
            provider
                .put("alice", "put-item", "put-once", 0, b"payload")
                .unwrap(),
            committed
        );
        let conflict = provider
            .put("alice", "put-item", "put-stale", 0, b"other")
            .unwrap();
        assert_eq!(
            conflict.outcome,
            ItemPutOutcome::Conflict {
                current_revision: 4
            }
        );
        assert_eq!(
            provider
                .put("alice", "put-item", "put-stale", 0, b"other")
                .unwrap(),
            conflict
        );
        assert_eq!(
            provider.get("alice", "put-item", None).unwrap().bytes,
            b"payload"
        );
        assert_eq!(
            provider.get("bob", "put-item", None),
            Err(PipeBrokerFault::NotFound)
        );
        let page = provider.feed("alice", None, 1).unwrap();
        assert_eq!(page.entries[0].path, "/docs/a");
        let stale_feed = page.next.unwrap();
        let snapshot = provider.snapshot("alice", None, 1).unwrap();
        let stale_snapshot = snapshot.next.unwrap();
        assert_eq!(
            provider.lookup("bob", "/docs/private").unwrap().item,
            "private"
        );
        assert_eq!(
            provider.lookup("alice", "/docs/private"),
            Err(PipeBrokerFault::NotFound)
        );
        provider
            .seed_file_entry("alice", "/docs/c", "c", b"c1")
            .unwrap();
        assert_eq!(
            provider.feed("alice", Some(&stale_feed), 1),
            Err(PipeBrokerFault::InvalidRequest)
        );
        assert_eq!(
            provider.snapshot("alice", Some(&stale_snapshot), 1),
            Err(PipeBrokerFault::InvalidRequest)
        );
        // Simulate a lost reply after commit: reopen and retry the same
        // request ID and content. The durable receipt must replay one commit.
        drop(provider);

        let mut reopened = SqliteFileEntryReadProvider::open(&database).unwrap();
        assert_eq!(
            reopened
                .put("alice", "put-item", "put-once", 0, b"payload")
                .unwrap(),
            committed
        );
        assert_eq!(
            reopened
                .put("alice", "put-item", "put-stale", 0, b"other")
                .unwrap(),
            conflict
        );
        assert_eq!(reopened.get("alice", "put-item", None).unwrap().revision, 4);
        assert_eq!(
            reopened.get("bob", "put-item", None),
            Err(PipeBrokerFault::NotFound)
        );
        assert_eq!(
            reopened.lookup("alice", "/docs/c").unwrap().item_revision,
            5
        );
        assert_eq!(reopened.feed("alice", None, 8).unwrap().entries.len(), 3);
        assert_eq!(
            reopened.snapshot("alice", None, 8).unwrap().entries.len(),
            3
        );
        assert_eq!(reopened.snapshot("bob", None, 8).unwrap().entries.len(), 1);
        let globally_bound = reopened.snapshot("alice", None, 1).unwrap().next.unwrap();
        reopened
            .seed_file_entry("bob", "/docs/other", "other", b"other")
            .unwrap();
        assert_eq!(
            reopened.snapshot("alice", Some(&globally_bound), 1),
            Err(PipeBrokerFault::InvalidRequest)
        );
    }

    #[test]
    fn file_entry_change_capacity_rejects_write_without_partial_rows_after_reopen() {
        let directory = TestDirectory::new();
        let database = directory.path().join("file-entry-change-capacity.sqlite");
        let mut provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        let baseline = provider
            .seed_file_entry("alice", "/base/kept", "kept", b"old")
            .unwrap();
        drop(provider);

        let connection = Connection::open(&database).unwrap();
        connection
            .execute_batch("PRAGMA foreign_keys=ON; BEGIN IMMEDIATE;")
            .unwrap();
        {
            let mut insert = connection
                .prepare(
                    "INSERT INTO file_entry_changes(owner,sequence,kind,entry_id,old_path,path,item,item_revision,replaced_entry_id) \
                     VALUES('alice',?1,'created',?2,NULL,'/base/kept','kept',1,NULL)",
                )
                .unwrap();
            for sequence in 2..=WINDOWS_OZMAFS_MAX_FILE_ENTRY_CHANGES {
                insert
                    .execute(params![sequence, baseline.entry_id as i64])
                    .unwrap();
            }
        }
        connection.execute_batch("COMMIT;").unwrap();
        drop(connection);

        let mut reopened = SqliteFileEntryReadProvider::open(&database).unwrap();
        let connection = reopened.connection.lock().unwrap();
        let before = ["revisions", "heads", "file_entries", "file_entry_changes"].map(|table| {
            connection
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get::<_, u64>(0)
                })
                .unwrap()
        });
        drop(connection);

        assert_eq!(
            reopened.seed_file_entry("alice", "/quota/overflow", "overflow", b"new"),
            Err(PipeBrokerFault::ResourceExhausted)
        );

        assert_eq!(reopened.lookup("alice", "/base/kept").unwrap(), baseline);
        assert_eq!(
            reopened.lookup("alice", "/quota/overflow"),
            Err(PipeBrokerFault::NotFound)
        );
        assert_eq!(
            reopened.get("alice", "overflow", None),
            Err(PipeBrokerFault::NotFound)
        );
        drop(reopened);

        let reopened = SqliteFileEntryReadProvider::open(&database).unwrap();
        let connection = reopened.connection.lock().unwrap();
        let after = ["revisions", "heads", "file_entries", "file_entry_changes"].map(|table| {
            connection
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get::<_, u64>(0)
                })
                .unwrap()
        });
        assert_eq!(before, after);
        assert_eq!(after, [1, 1, 1, WINDOWS_OZMAFS_MAX_FILE_ENTRY_CHANGES]);
        let overflow_revisions: u64 = connection
            .query_row(
                "SELECT count(*) FROM revisions WHERE owner='alice' AND item='overflow'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(overflow_revisions, 0);
    }

    #[test]
    fn windows_file_entry_change_capacity_matches_shared_vector_without_partial_state() {
        let vector: Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/file-entry-change-capacity-v1.json"
        ))
        .unwrap();
        let directory = TestDirectory::new();
        let database = directory
            .path()
            .join("file-entry-change-capacity-vector.sqlite");
        let mut provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        provider.file_entry_change_owner_limit =
            vector["per_owner_change_capacity"].as_u64().unwrap();
        provider.file_entry_change_global_limit =
            vector["global_change_capacity"].as_u64().unwrap();
        let decode = |hex: &str| {
            hex.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        for item in vector["items"].as_array().unwrap() {
            provider
                .put(
                    item["owner"].as_str().unwrap(),
                    item["item"].as_str().unwrap(),
                    &format!("seed-{}", item["owner"].as_str().unwrap()),
                    0,
                    &decode(item["payload_hex"].as_str().unwrap()),
                )
                .unwrap();
        }
        for entry in vector["accepted_entries"].as_array().unwrap() {
            provider
                .seed_file_entry(
                    entry["owner"].as_str().unwrap(),
                    entry["path"].as_str().unwrap(),
                    entry["item"].as_str().unwrap(),
                    b"entry-payload",
                )
                .unwrap();
        }
        let state = |provider: &SqliteFileEntryReadProvider| {
            let connection = provider.connection.lock().unwrap();
            let revisions = {
                let mut q = connection.prepare("SELECT revision,owner,item,digest,hex(payload) FROM revisions ORDER BY revision").unwrap();
                q.query_map([], |r| {
                    Ok((
                        r.get::<_, u64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
            };
            let heads = {
                let mut q = connection
                    .prepare("SELECT owner,item,revision FROM heads ORDER BY owner,item")
                    .unwrap();
                q.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, u64>(2)?,
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
            };
            let entries = {
                let mut q = connection
                    .prepare(
                        "SELECT entry_id,owner,path,item FROM file_entries ORDER BY owner,path",
                    )
                    .unwrap();
                q.query_map([], |r| {
                    Ok((
                        r.get::<_, u64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
            };
            let changes = {
                let mut q = connection.prepare("SELECT owner,sequence,kind,entry_id,old_path,path,item,item_revision,replaced_entry_id FROM file_entry_changes ORDER BY owner,sequence").unwrap();
                q.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, u64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, u64>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, u64>(7)?,
                        r.get::<_, Option<u64>>(8)?,
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
            };
            serde_json::json!({"revisions":revisions,"heads":heads,"entries":entries,"changes":changes})
        };
        let before_owner_denial = state(&provider);
        assert_eq!(before_owner_denial["entries"].as_array().unwrap().len(), 4);
        let owner_denial_payloads = vector["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| {
                provider
                    .get(
                        item["owner"].as_str().unwrap(),
                        item["item"].as_str().unwrap(),
                        None,
                    )
                    .unwrap()
                    .bytes
            })
            .collect::<Vec<_>>();
        let denial = &vector["owner_capacity_denial"];
        assert_eq!(
            provider.seed_file_entry(
                denial["owner"].as_str().unwrap(),
                denial["path"].as_str().unwrap(),
                denial["item"].as_str().unwrap(),
                b"denied"
            ),
            Err(PipeBrokerFault::ResourceExhausted)
        );
        assert_eq!(state(&provider), before_owner_denial);
        assert_eq!(
            vector["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| provider
                    .get(
                        item["owner"].as_str().unwrap(),
                        item["item"].as_str().unwrap(),
                        None
                    )
                    .unwrap()
                    .bytes)
                .collect::<Vec<_>>(),
            owner_denial_payloads
        );
        let fill = &vector["global_fill_entry"];
        provider
            .seed_file_entry(
                fill["owner"].as_str().unwrap(),
                fill["path"].as_str().unwrap(),
                fill["item"].as_str().unwrap(),
                b"entry-payload",
            )
            .unwrap();
        let before_global_denial = state(&provider);
        let global_denial_payloads = vector["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| {
                provider
                    .get(
                        item["owner"].as_str().unwrap(),
                        item["item"].as_str().unwrap(),
                        None,
                    )
                    .unwrap()
                    .bytes
            })
            .collect::<Vec<_>>();
        let denial = &vector["global_capacity_denial"];
        assert_eq!(
            provider.seed_file_entry(
                denial["owner"].as_str().unwrap(),
                denial["path"].as_str().unwrap(),
                denial["item"].as_str().unwrap(),
                b"denied"
            ),
            Err(PipeBrokerFault::ResourceExhausted)
        );
        assert_eq!(state(&provider), before_global_denial);
        assert_eq!(
            vector["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| provider
                    .get(
                        item["owner"].as_str().unwrap(),
                        item["item"].as_str().unwrap(),
                        None
                    )
                    .unwrap()
                    .bytes)
                .collect::<Vec<_>>(),
            global_denial_payloads
        );
        for owner in ["change-owner-a", "change-owner-b"] {
            let feed = FileEntryReadProvider::feed(&mut provider, owner, None, 8).unwrap();
            let paths: Vec<_> = feed
                .entries
                .iter()
                .map(|entry| entry.path.as_str())
                .collect();
            let sequences: Vec<_> = feed.entries.iter().map(|entry| entry.sequence).collect();
            let suffix = if owner == "change-owner-a" { "a" } else { "b" };
            assert_eq!(
                paths,
                vector["final_state"][format!("owner_{suffix}_paths")]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|path| path.as_str().unwrap())
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                sequences,
                vector["final_state"][format!("owner_{suffix}_sequences")]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|sequence| sequence.as_u64().unwrap())
                    .collect::<Vec<_>>()
            );
        }
        drop(provider);
        let mut reopened = SqliteFileEntryReadProvider::open(&database).unwrap();
        assert_eq!(state(&reopened), before_global_denial);
        assert_eq!(
            FileEntryReadProvider::feed(&mut reopened, "change-owner-a", None, 8)
                .unwrap()
                .entries
                .len(),
            3
        );
        assert_eq!(
            FileEntryReadProvider::feed(&mut reopened, "change-owner-b", None, 8)
                .unwrap()
                .entries
                .len(),
            2
        );
    }

    #[test]
    fn windows_file_entry_capacity_matches_shared_vector_without_partial_state() {
        let vector: Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/file-entry-capacity-v1.json"
        ))
        .unwrap();
        let directory = TestDirectory::new();
        let database = directory.path().join("file-entry-capacity-vector.sqlite");
        let mut provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        provider.file_entry_owner_limit = vector["per_owner_entry_capacity"].as_u64().unwrap();
        provider.file_entry_global_limit = vector["global_entry_capacity"].as_u64().unwrap();
        provider.file_entry_change_owner_limit =
            vector["per_owner_change_capacity"].as_u64().unwrap();
        provider.file_entry_change_global_limit =
            vector["global_change_capacity"].as_u64().unwrap();
        let decode = |hex: &str| {
            hex.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        for item in vector["items"].as_array().unwrap() {
            provider
                .put(
                    item["owner"].as_str().unwrap(),
                    item["item"].as_str().unwrap(),
                    &format!("seed-{}", item["owner"].as_str().unwrap()),
                    0,
                    &decode(item["payload_hex"].as_str().unwrap()),
                )
                .unwrap();
        }
        {
            let connection = provider.connection.lock().unwrap();
            connection.execute_batch("PRAGMA query_only=OFF;").unwrap();
            for entry in vector["accepted_entries"].as_array().unwrap() {
                let owner = entry["owner"].as_str().unwrap();
                let path = entry["path"].as_str().unwrap();
                let item = entry["item"].as_str().unwrap();
                let revision: u64 = connection
                    .query_row(
                        "SELECT revision FROM heads WHERE owner=?1 AND item=?2",
                        params![owner, item],
                        |row| row.get(0),
                    )
                    .unwrap();
                connection
                    .execute(
                        "INSERT INTO file_entries(owner,path,item) VALUES(?1,?2,?3)",
                        params![owner, path, item],
                    )
                    .unwrap();
                let entry_id = connection.last_insert_rowid() as u64;
                let sequence: u64 = connection
                    .query_row(
                        "SELECT COALESCE(MAX(sequence),0)+1 FROM file_entry_changes WHERE owner=?1",
                        [owner],
                        |row| row.get(0),
                    )
                    .unwrap();
                connection.execute(
                    "INSERT INTO file_entry_changes(owner,sequence,kind,entry_id,old_path,path,item,item_revision,replaced_entry_id) VALUES(?1,?2,'created',?3,NULL,?4,?5,?6,NULL)",
                    params![owner, sequence, entry_id, path, item, revision],
                ).unwrap();
            }
            connection.execute_batch("PRAGMA query_only=ON;").unwrap();
        }
        let state = |provider: &SqliteFileEntryReadProvider| {
            let connection = provider.connection.lock().unwrap();
            let revisions = {
                let mut q = connection.prepare("SELECT revision,owner,item,digest,hex(payload) FROM revisions ORDER BY revision").unwrap();
                q.query_map([], |r| {
                    Ok((
                        r.get::<_, u64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
            };
            let heads = {
                let mut q = connection
                    .prepare("SELECT owner,item,revision FROM heads ORDER BY owner,item")
                    .unwrap();
                q.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, u64>(2)?,
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
            };
            let receipts = {
                let mut q = connection.prepare("SELECT owner,request_id,item,expected_revision,digest,hex(payload),payload_bytes,result_revision,current_revision,outcome FROM receipts ORDER BY owner,request_id").unwrap();
                q.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, u64>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, u64>(6)?,
                        r.get::<_, Option<u64>>(7)?,
                        r.get::<_, Option<u64>>(8)?,
                        r.get::<_, String>(9)?,
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
            };
            let entries = {
                let mut q = connection
                    .prepare(
                        "SELECT entry_id,owner,path,item FROM file_entries ORDER BY owner,path",
                    )
                    .unwrap();
                q.query_map([], |r| {
                    Ok((
                        r.get::<_, u64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
            };
            let changes = {
                let mut q = connection.prepare("SELECT owner,sequence,kind,entry_id,old_path,path,item,item_revision,replaced_entry_id FROM file_entry_changes ORDER BY owner,sequence").unwrap();
                q.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, u64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, u64>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, u64>(7)?,
                        r.get::<_, Option<u64>>(8)?,
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
            };
            serde_json::json!({"revisions":revisions,"heads":heads,"receipts":receipts,"entries":entries,"changes":changes})
        };
        let before_owner_denial = state(&provider);
        assert_eq!(before_owner_denial["entries"].as_array().unwrap().len(), 4);
        let owner_denial_payloads = vector["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| {
                provider
                    .get(
                        item["owner"].as_str().unwrap(),
                        item["item"].as_str().unwrap(),
                        None,
                    )
                    .unwrap()
                    .bytes
            })
            .collect::<Vec<_>>();
        let denial = &vector["owner_capacity_denial"];
        assert_eq!(
            provider.seed_file_entry(
                denial["owner"].as_str().unwrap(),
                denial["path"].as_str().unwrap(),
                denial["item"].as_str().unwrap(),
                b"denied"
            ),
            Err(PipeBrokerFault::ResourceExhausted)
        );
        assert_eq!(state(&provider), before_owner_denial);
        assert_eq!(
            vector["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| provider
                    .get(
                        item["owner"].as_str().unwrap(),
                        item["item"].as_str().unwrap(),
                        None
                    )
                    .unwrap()
                    .bytes)
                .collect::<Vec<_>>(),
            owner_denial_payloads
        );
        let fill = &vector["global_fill_entry"];
        provider
            .seed_file_entry(
                fill["owner"].as_str().unwrap(),
                fill["path"].as_str().unwrap(),
                fill["item"].as_str().unwrap(),
                b"entry-payload",
            )
            .unwrap();
        let before_global_denial = state(&provider);
        let global_denial_payloads = vector["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| {
                provider
                    .get(
                        item["owner"].as_str().unwrap(),
                        item["item"].as_str().unwrap(),
                        None,
                    )
                    .unwrap()
                    .bytes
            })
            .collect::<Vec<_>>();
        let denial = &vector["global_capacity_denial"];
        assert_eq!(
            provider.seed_file_entry(
                denial["owner"].as_str().unwrap(),
                denial["path"].as_str().unwrap(),
                denial["item"].as_str().unwrap(),
                b"denied"
            ),
            Err(PipeBrokerFault::ResourceExhausted)
        );
        assert_eq!(state(&provider), before_global_denial);
        assert_eq!(
            vector["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| provider
                    .get(
                        item["owner"].as_str().unwrap(),
                        item["item"].as_str().unwrap(),
                        None
                    )
                    .unwrap()
                    .bytes)
                .collect::<Vec<_>>(),
            global_denial_payloads
        );
        for owner in ["entry-owner-a", "entry-owner-b"] {
            let feed = FileEntryReadProvider::feed(&mut provider, owner, None, 8).unwrap();
            let paths: Vec<_> = feed
                .entries
                .iter()
                .map(|entry| entry.path.as_str())
                .collect();
            let sequences: Vec<_> = feed.entries.iter().map(|entry| entry.sequence).collect();
            let suffix = if owner == "entry-owner-a" { "a" } else { "b" };
            assert_eq!(
                paths,
                vector["final_state"][format!("owner_{suffix}_paths")]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|path| path.as_str().unwrap())
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                sequences,
                vector["final_state"][format!("owner_{suffix}_sequences")]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|sequence| sequence.as_u64().unwrap())
                    .collect::<Vec<_>>()
            );
        }
        drop(provider);
        let mut reopened = SqliteFileEntryReadProvider::open(&database).unwrap();
        assert_eq!(state(&reopened), before_global_denial);
        assert_eq!(
            FileEntryReadProvider::feed(&mut reopened, "entry-owner-a", None, 8)
                .unwrap()
                .entries
                .len(),
            3
        );
        assert_eq!(
            FileEntryReadProvider::feed(&mut reopened, "entry-owner-b", None, 8)
                .unwrap()
                .entries
                .len(),
            2
        );
    }

    #[test]
    fn file_entry_capacity_rejects_write_without_partial_rows_after_reopen() {
        let directory = TestDirectory::new();
        let database = directory.path().join("file-entry-capacity.sqlite");
        let mut provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        let baseline = provider
            .seed_file_entry("alice", "/base/kept", "kept", b"old")
            .unwrap();
        drop(provider);

        let connection = Connection::open(&database).unwrap();
        connection
            .execute_batch("PRAGMA foreign_keys=ON; BEGIN IMMEDIATE;")
            .unwrap();
        {
            let mut insert = connection
                .prepare("INSERT INTO file_entries(owner,path,item) VALUES('alice',?1,'kept')")
                .unwrap();
            for index in 1..WINDOWS_OZMAFS_MAX_FILE_ENTRIES {
                let path = format!("/bulk/{index}");
                insert.execute([path]).unwrap();
            }
        }
        connection.execute_batch("COMMIT;").unwrap();
        drop(connection);

        fn state(provider: &SqliteFileEntryReadProvider) -> [u64; 4] {
            let connection = provider.connection.lock().unwrap();
            ["revisions", "heads", "file_entries", "file_entry_changes"].map(|table| {
                connection
                    .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                        row.get::<_, u64>(0)
                    })
                    .unwrap()
            })
        }

        let mut reopened = SqliteFileEntryReadProvider::open(&database).unwrap();
        let before = state(&reopened);
        assert_eq!(before, [1, 1, WINDOWS_OZMAFS_MAX_FILE_ENTRIES, 1]);
        assert_eq!(reopened.lookup("alice", "/base/kept").unwrap(), baseline);
        assert_eq!(reopened.get("alice", "kept", None).unwrap().bytes, b"old");
        let feed = reopened.feed("alice", None, 4).unwrap();
        assert_eq!(feed.entries.len(), 1);
        assert_eq!(feed.entries[0].path, "/base/kept");
        assert!(feed.next.is_none());

        assert_eq!(
            reopened.seed_file_entry("alice", "/quota/overflow", "overflow", b"new"),
            Err(PipeBrokerFault::ResourceExhausted)
        );
        assert_eq!(state(&reopened), before);
        assert_eq!(reopened.lookup("alice", "/base/kept").unwrap(), baseline);
        assert_eq!(reopened.get("alice", "kept", None).unwrap().bytes, b"old");
        assert_eq!(
            reopened.lookup("alice", "/quota/overflow"),
            Err(PipeBrokerFault::NotFound)
        );
        assert_eq!(
            reopened.get("alice", "overflow", None),
            Err(PipeBrokerFault::NotFound)
        );
        let feed = reopened.feed("alice", None, 4).unwrap();
        assert_eq!(feed.entries.len(), 1);
        assert_eq!(feed.entries[0].path, "/base/kept");
        assert!(feed.next.is_none());
        drop(reopened);

        let mut reopened = SqliteFileEntryReadProvider::open(&database).unwrap();
        assert_eq!(state(&reopened), before);
        assert_eq!(reopened.lookup("alice", "/base/kept").unwrap(), baseline);
        assert_eq!(reopened.get("alice", "kept", None).unwrap().bytes, b"old");
        assert_eq!(
            reopened.lookup("alice", "/quota/overflow"),
            Err(PipeBrokerFault::NotFound)
        );
        assert_eq!(
            reopened.get("alice", "overflow", None),
            Err(PipeBrokerFault::NotFound)
        );
        let feed = reopened.feed("alice", None, 4).unwrap();
        assert_eq!(feed.entries.len(), 1);
        assert_eq!(feed.entries[0].path, "/base/kept");
        assert!(feed.next.is_none());
    }

    #[test]
    fn durable_file_entry_sqlite_feed_cursor_resumes_across_reopen_without_cross_owner_leakage() {
        let directory = TestDirectory::new();
        let database = directory.path().join("file-entry-feed-pages.sqlite");
        let mut provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        provider
            .seed_file_entry("alice", "/feed/a", "a", b"a")
            .unwrap();
        provider
            .seed_file_entry("bob", "/private/b", "b", b"b")
            .unwrap();
        provider
            .seed_file_entry("alice", "/feed/b", "b", b"b")
            .unwrap();
        provider
            .seed_file_entry("bob", "/private/c", "c", b"c")
            .unwrap();
        provider
            .seed_file_entry("alice", "/feed/c", "c", b"c")
            .unwrap();
        provider
            .seed_file_entry("bob", "/private/d", "d", b"d")
            .unwrap();
        provider
            .seed_file_entry("alice", "/feed/d", "d", b"d")
            .unwrap();

        let first = provider.feed("alice", None, 2).unwrap();
        assert_eq!(
            first
                .entries
                .iter()
                .map(|entry| (entry.sequence, entry.path.as_str()))
                .collect::<Vec<_>>(),
            vec![(1, "/feed/a"), (2, "/feed/b")]
        );
        let resume = first.next.clone().expect("Alice has a second page");
        let bob_cursor = provider.feed("bob", None, 1).unwrap().next.unwrap();
        assert_eq!(
            provider.feed("alice", Some(&bob_cursor), 2),
            Err(PipeBrokerFault::InvalidRequest)
        );
        drop(provider);

        let mut reopened = SqliteFileEntryReadProvider::open(&database).unwrap();
        let second = reopened.feed("alice", Some(&resume), 2).unwrap();
        assert_eq!(
            second
                .entries
                .iter()
                .map(|entry| (entry.sequence, entry.path.as_str()))
                .collect::<Vec<_>>(),
            vec![(3, "/feed/c"), (4, "/feed/d")]
        );
        assert!(second.next.is_none());

        let stale = reopened.feed("alice", None, 2).unwrap().next.unwrap();
        reopened
            .seed_file_entry("alice", "/feed/e", "e", b"e")
            .unwrap();
        assert_eq!(
            reopened.feed("alice", Some(&stale), 2),
            Err(PipeBrokerFault::InvalidRequest)
        );
    }

    #[test]
    fn durable_file_entry_provider_pins_database_path_until_drop() {
        let directory = TestDirectory::new();
        let database = directory.path().join("pinned-file-entries.sqlite");
        let moved = directory.path().with_extension("moved");
        let provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        assert!(database.is_file());
        assert!(fs::rename(directory.path(), &moved).is_err());
        drop(provider);
        fs::rename(directory.path(), &moved).unwrap();
        fs::rename(&moved, directory.path()).unwrap();
    }

    const OZMAFS_CRASH_CHILD_OPERATION: &str = "OZMAOS_TEST_OZMAFS_CRASH_CHILD_OPERATION";
    const OZMAFS_CRASH_CHILD_DATABASE: &str = "OZMAOS_TEST_OZMAFS_CRASH_CHILD_DATABASE";

    fn run_ozmafs_crash_child(database: &Path, operation: &str) {
        let executable = std::env::current_exe().expect("resolve Windows host test binary");
        let output = std::process::Command::new(executable)
            .args([
                "--exact",
                "sqlite_private_settings_tests::ozmafs_crash_child",
                "--nocapture",
            ])
            .env(OZMAFS_CRASH_CHILD_OPERATION, operation)
            .env(OZMAFS_CRASH_CHILD_DATABASE, database)
            .output()
            .expect("launch isolated SQLite crash child");
        assert_eq!(
            output.status.code(),
            Some(86),
            "child did not terminate at its test-only mid-transaction failpoint; stdout={}; stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    #[test]
    fn ozmafs_crash_child() {
        let Some(operation) = std::env::var_os(OZMAFS_CRASH_CHILD_OPERATION) else {
            return;
        };
        let database = PathBuf::from(
            std::env::var_os(OZMAFS_CRASH_CHILD_DATABASE)
                .expect("parent supplies child database path"),
        );
        let operation = operation.to_str().expect("operation is Unicode");
        if operation == "receipt_migration" {
            std::env::set_var(
                "OZMAOS_TEST_OZMAFS_CRASH_AT",
                "receipt_payload_bytes_after_alter",
            );
        } else if operation == "receipt_outcome_migration" {
            std::env::set_var("OZMAOS_TEST_OZMAFS_CRASH_AT", "receipt_outcome_after_alter");
        }
        let mut provider = SqliteFileEntryReadProvider::open(database).unwrap();
        match operation {
            "seed_file_entry" => {
                std::env::set_var("OZMAOS_TEST_OZMAFS_CRASH_AT", "seed_file_entry_after_entry");
                let _ = provider.seed_file_entry("alice", "/crash/partial", "partial", b"new");
            }
            "replace_file_entry" => {
                std::env::set_var("OZMAOS_TEST_OZMAFS_CRASH_AT", "seed_file_entry_after_entry");
                let _ = provider.seed_file_entry("alice", "/base/kept", "partial", b"new");
            }
            "move_file_entry" => {
                std::env::set_var("OZMAOS_TEST_OZMAFS_CRASH_AT", "move_file_entry_after_entry");
                let _ =
                    provider.move_file_entry("alice", "/base/source", "/base/destination", true);
            }
            "item_put" => {
                std::env::set_var("OZMAOS_TEST_OZMAFS_CRASH_AT", "item_put_after_head");
                let _ = provider.put("alice", "partial", "put-partial", 0, b"new");
            }
            "receipt_migration" => {}
            "receipt_outcome_migration" => {}
            unknown => panic!("unknown crash child operation: {unknown}"),
        }
        panic!("configured crash failpoint was not reached");
    }

    #[test]
    fn interrupted_seed_file_entry_rolls_back_all_rows_after_reopen() {
        let directory = TestDirectory::new();
        let database = directory.path().join("interrupted-seed.sqlite");
        let mut provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        let baseline = provider
            .seed_file_entry("alice", "/base/kept", "kept", b"old")
            .unwrap();
        drop(provider);

        run_ozmafs_crash_child(&database, "seed_file_entry");

        let mut reopened = SqliteFileEntryReadProvider::open(&database).unwrap();
        assert_eq!(reopened.lookup("alice", "/base/kept").unwrap(), baseline);
        assert_eq!(
            reopened.lookup("alice", "/crash/partial"),
            Err(PipeBrokerFault::NotFound)
        );
        assert_eq!(
            reopened.get("alice", "partial", None),
            Err(PipeBrokerFault::NotFound)
        );
        let page = reopened.feed("alice", None, 8).unwrap();
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].path, "/base/kept");
        let connection = reopened.connection.lock().unwrap();
        for (table, expected) in [
            ("revisions", 1),
            ("heads", 1),
            ("file_entries", 1),
            ("file_entry_changes", 1),
            ("receipts", 0),
        ] {
            let count: u64 = connection
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(count, expected, "unexpected recovered row count in {table}");
        }
        let partial_revisions: u64 = connection
            .query_row(
                "SELECT count(*) FROM revisions WHERE owner='alice' AND item='partial'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(partial_revisions, 0, "crashed revision must not survive");
    }

    #[test]
    fn interrupted_file_entry_replacement_restores_old_mapping_after_reopen() {
        let directory = TestDirectory::new();
        let database = directory.path().join("interrupted-replacement.sqlite");
        let mut provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        let baseline = provider
            .seed_file_entry("alice", "/base/kept", "kept", b"old")
            .unwrap();
        drop(provider);

        run_ozmafs_crash_child(&database, "replace_file_entry");

        let mut reopened = SqliteFileEntryReadProvider::open(&database).unwrap();
        assert_eq!(reopened.lookup("alice", "/base/kept").unwrap(), baseline);
        assert_eq!(
            reopened.lookup("alice", "/crash/partial"),
            Err(PipeBrokerFault::NotFound)
        );
        assert_eq!(reopened.get("alice", "kept", None).unwrap().bytes, b"old");
        assert_eq!(
            reopened.get("alice", "partial", None),
            Err(PipeBrokerFault::NotFound)
        );
        let page = reopened.feed("alice", None, 8).unwrap();
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].path, "/base/kept");
        assert_eq!(page.entries[0].item, "kept");
        let connection = reopened.connection.lock().unwrap();
        for (table, expected) in [
            ("revisions", 1),
            ("heads", 1),
            ("file_entries", 1),
            ("file_entry_changes", 1),
            ("receipts", 0),
        ] {
            let count: u64 = connection
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(
                count, expected,
                "replacement changed recovered {table} rows"
            );
        }
        let partial_revisions: u64 = connection
            .query_row(
                "SELECT count(*) FROM revisions WHERE owner='alice' AND item='partial'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            partial_revisions, 0,
            "replacement revision must not survive"
        );
    }

    #[test]
    fn interrupted_file_entry_move_reopens_atomically_and_exact_retry_commits_once() {
        let directory = TestDirectory::new();
        let database = directory.path().join("interrupted-move.sqlite");
        let mut provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        let source = provider
            .seed_file_entry("alice", "/base/source", "source", b"source-bytes")
            .unwrap();
        let destination = provider
            .seed_file_entry(
                "alice",
                "/base/destination",
                "destination",
                b"old-destination",
            )
            .unwrap();
        let foreign = provider
            .seed_file_entry("bob", "/base/destination", "foreign", b"foreign")
            .unwrap();
        drop(provider);

        run_ozmafs_crash_child(&database, "move_file_entry");

        let mut reopened = SqliteFileEntryReadProvider::open(&database).unwrap();
        assert_eq!(reopened.lookup("alice", "/base/source").unwrap(), source);
        assert_eq!(
            reopened.lookup("alice", "/base/destination").unwrap(),
            destination
        );
        assert_eq!(
            reopened.lookup("bob", "/base/destination").unwrap(),
            foreign
        );
        let unchanged = reopened.feed("alice", None, 8).unwrap();
        assert_eq!(unchanged.entries.len(), 2);

        let moved = reopened
            .move_file_entry("alice", "/base/source", "/base/destination", true)
            .unwrap();
        assert_eq!(moved.entry_id, source.entry_id);
        assert_eq!(moved.item, "source");
        assert_eq!(
            reopened.lookup("alice", "/base/source"),
            Err(PipeBrokerFault::NotFound)
        );
        assert_eq!(
            reopened.lookup("alice", "/base/destination").unwrap(),
            moved
        );
        assert_eq!(
            reopened.lookup("bob", "/base/destination").unwrap(),
            foreign
        );
        let feed = reopened.feed("alice", None, 8).unwrap();
        assert_eq!(feed.entries.len(), 3);
        let change = feed.entries.last().unwrap();
        assert_eq!(change.kind, FileEntryChangeKind::Replaced);
        assert_eq!(change.old_path.as_deref(), Some("/base/source"));
        assert_eq!(change.path, "/base/destination");
        assert_eq!(change.entry_id, source.entry_id);
        assert_eq!(change.replaced_entry_id, Some(destination.entry_id));
        let snapshot = reopened.snapshot("alice", None, 8).unwrap();
        assert_eq!(snapshot.entries.len(), 1);
        assert_eq!(snapshot.entries[0], moved);
        let connection = reopened.connection.lock().unwrap();
        let alice_edges: u64 = connection
            .query_row(
                "SELECT count(*) FROM file_entries WHERE owner='alice'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let bob_edges: u64 = connection
            .query_row(
                "SELECT count(*) FROM file_entries WHERE owner='bob'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!((alice_edges, bob_edges), (1, 1));
    }

    #[test]
    fn windows_file_entry_move_matches_owner_and_replacement_semantics() {
        let directory = TestDirectory::new();
        let database = directory.path().join("move-semantics.sqlite");
        let mut provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        let source = provider
            .seed_file_entry("alice", "/source", "source", b"source")
            .unwrap();
        let destination = provider
            .seed_file_entry("alice", "/destination", "destination", b"destination")
            .unwrap();
        let foreign = provider
            .seed_file_entry("bob", "/destination", "foreign", b"foreign")
            .unwrap();
        let cursor = provider.feed("alice", None, 1).unwrap().next.unwrap();

        assert_eq!(
            provider.move_file_entry("alice", "/source", "/destination", false),
            Err(PipeBrokerFault::Conflict)
        );
        let unchanged_feed = provider.feed("alice", None, 8).unwrap();
        assert_eq!(unchanged_feed.entries.len(), 2);
        assert_eq!(provider.lookup("alice", "/source").unwrap(), source);
        assert_eq!(
            provider.move_file_entry("bob", "/source", "/destination", true),
            Err(PipeBrokerFault::NotFound)
        );

        let same_path = provider
            .move_file_entry("alice", "/source", "/source", true)
            .unwrap();
        assert_eq!(same_path, source);
        assert_eq!(provider.feed("alice", None, 8).unwrap().entries.len(), 2);

        let moved = provider
            .move_file_entry("alice", "/source", "/destination", true)
            .unwrap();
        assert_eq!(moved.entry_id, source.entry_id);
        assert_eq!(moved.item, source.item);
        assert_eq!(
            provider.lookup("alice", "/source"),
            Err(PipeBrokerFault::NotFound)
        );
        assert_eq!(provider.lookup("alice", "/destination").unwrap(), moved);
        assert_eq!(provider.lookup("bob", "/destination").unwrap(), foreign);
        assert_eq!(
            provider.feed("alice", Some(&cursor), 1),
            Err(PipeBrokerFault::InvalidRequest)
        );
        let feed = provider.feed("alice", None, 8).unwrap();
        assert_eq!(feed.entries.len(), 3);
        let replacement = feed.entries.last().unwrap();
        assert_eq!(replacement.kind, FileEntryChangeKind::Replaced);
        assert_eq!(replacement.old_path.as_deref(), Some("/source"));
        assert_eq!(replacement.replaced_entry_id, Some(destination.entry_id));
        assert_eq!(
            provider.snapshot("alice", None, 8).unwrap().entries,
            [moved]
        );
    }

    #[test]
    fn windows_file_entry_move_matches_shared_vector_after_reopen() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/file-entry-move-v1.json"
        ))
        .unwrap();
        assert_eq!(vector["vector_version"], 1);
        let owner = vector["scope"]["owner"].as_str().unwrap();
        let other_owner = vector["scope"]["other_owner"].as_str().unwrap();
        let decode = |hex: &str| {
            assert_eq!(hex.len() % 2, 0, "file-entry vector hex must be even");
            hex.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let directory = TestDirectory::new();
        let database = directory.path().join("move-vector.sqlite");
        let mut provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        for seed in vector["seeds"].as_array().unwrap() {
            provider
                .seed_file_entry(
                    seed["owner"].as_str().unwrap(),
                    seed["path"].as_str().unwrap(),
                    seed["item"].as_str().unwrap(),
                    &decode(seed["payload_hex"].as_str().unwrap()),
                )
                .unwrap();
        }
        for operation in vector["operations"].as_array().unwrap() {
            assert_eq!(operation["kind"], "move");
            let result = provider.move_file_entry(
                operation["owner"].as_str().unwrap(),
                operation["from"].as_str().unwrap(),
                operation["to"].as_str().unwrap(),
                operation["replace"].as_bool().unwrap(),
            );
            match operation["result"].as_str().unwrap() {
                "conflict" => assert_eq!(result, Err(PipeBrokerFault::Conflict)),
                "not_found" => assert_eq!(result, Err(PipeBrokerFault::NotFound)),
                "no_op" | "replaced" => {
                    assert_eq!(result.unwrap().path, operation["to"].as_str().unwrap())
                }
                unknown => panic!("unknown move vector outcome {unknown}"),
            }
        }
        drop(provider);

        let mut provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        let project_entries = |entries: &[FileEntry]| {
            serde_json::Value::Array(
                entries
                    .iter()
                    .map(|entry| serde_json::json!({"path": entry.path, "item": entry.item}))
                    .collect::<Vec<_>>(),
            )
        };
        assert_eq!(
            project_entries(&provider.snapshot(owner, None, 8).unwrap().entries),
            vector["expected"]["alice_entries"]
        );
        assert_eq!(
            project_entries(&provider.snapshot(other_owner, None, 8).unwrap().entries),
            vector["expected"]["bob_entries"]
        );
        let changes = provider.feed(owner, None, 8).unwrap();
        let projected_changes = serde_json::Value::Array(
            changes
                .entries
                .iter()
                .map(|entry| {
                    serde_json::json!({
                        "kind": serde_json::to_value(entry.kind).unwrap(),
                        "old_path": entry.old_path,
                        "path": entry.path,
                        "item": entry.item,
                        "replaced": entry.replaced_entry_id.is_some()
                    })
                })
                .collect::<Vec<_>>(),
        );
        assert_eq!(projected_changes, vector["expected"]["alice_changes"]);
    }

    #[test]
    fn windows_file_entry_mutation_receipts_match_shared_vector_after_reopen() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/file-entry-mutation-v1.json"
        ))
        .unwrap();
        assert_eq!(vector["vector_version"], 1);
        let owner = vector["scope"]["owner"].as_str().unwrap();
        let other_owner = vector["scope"]["other_owner"].as_str().unwrap();
        let decode = |hex: &str| {
            assert_eq!(hex.len() % 2, 0, "mutation vector hex must be even");
            hex.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let directory = TestDirectory::new();
        let database = directory.path().join("mutation-vector.sqlite");
        let mut provider = Some(SqliteFileEntryReadProvider::open(&database).unwrap());
        for seed in vector["seeds"].as_array().unwrap() {
            let seeded = provider
                .as_mut()
                .unwrap()
                .seed_file_entry(
                    seed["owner"].as_str().unwrap(),
                    seed["entry_path"].as_str().unwrap(),
                    seed["item"].as_str().unwrap(),
                    &decode(seed["payload_hex"].as_str().unwrap()),
                )
                .unwrap();
            assert_eq!(seeded.item_revision, seed["revision"].as_u64().unwrap());
        }

        let mut responses = BTreeMap::<(String, String), FileEntry>::new();
        for operation in vector["operations"].as_array().unwrap() {
            if operation["reopen_before"] == true {
                drop(provider.take());
                provider = Some(SqliteFileEntryReadProvider::open(&database).unwrap());
            }
            let operation_owner = operation["owner"].as_str().unwrap();
            let request_id = operation["request_id"].as_str().unwrap();
            let result = match operation["kind"].as_str().unwrap() {
                "create" => FileEntryMutationProvider::create(
                    provider.as_mut().unwrap(),
                    operation_owner,
                    request_id,
                    &FileEntryCreateRequest {
                        item: operation["item"].as_str().unwrap().to_owned(),
                        path: operation["path"].as_str().unwrap().to_owned(),
                        replace: operation["replace"].as_bool().unwrap(),
                    },
                ),
                "move" => FileEntryMutationProvider::move_entry(
                    provider.as_mut().unwrap(),
                    operation_owner,
                    request_id,
                    &FileEntryMoveRequest {
                        from: operation["from"].as_str().unwrap().to_owned(),
                        to: operation["to"].as_str().unwrap().to_owned(),
                        replace: operation["replace"].as_bool().unwrap(),
                    },
                ),
                unknown => panic!("unknown file-entry mutation kind {unknown}"),
            };
            let key = (operation_owner.to_owned(), request_id.to_owned());
            match operation["outcome"].as_str().unwrap() {
                "conflict" => assert_eq!(result, Err(PipeBrokerFault::Conflict)),
                "replay" => {
                    let replay = result.unwrap();
                    let committed = responses.get(&key).expect("replay has a prior effect");
                    assert_eq!(
                        serde_json::to_vec(&replay).unwrap(),
                        serde_json::to_vec(committed).unwrap(),
                        "replay must return the exact original response"
                    );
                }
                "created" | "moved" | "no_op" => {
                    assert!(responses.insert(key, result.unwrap()).is_none());
                }
                unknown => panic!("unknown mutation vector outcome {unknown}"),
            }
        }
        drop(provider.take());
        provider = Some(SqliteFileEntryReadProvider::open(&database).unwrap());
        let provider = provider.as_mut().unwrap();
        let project_entries = |entries: &[FileEntry]| {
            serde_json::Value::Array(
                entries
                    .iter()
                    .map(|entry| {
                        serde_json::json!({
                            "path": entry.path,
                            "item": entry.item,
                            "item_revision": entry.item_revision,
                        })
                    })
                    .collect(),
            )
        };
        for (entry_owner, entry_key, change_key) in [
            (owner, "alice_entries", "alice_changes"),
            (other_owner, "bob_entries", "bob_changes"),
        ] {
            assert_eq!(
                project_entries(&provider.snapshot(entry_owner, None, 128).unwrap().entries),
                vector["expected"][entry_key]
            );
            let changes = provider.feed(entry_owner, None, 128).unwrap();
            assert_eq!(
                serde_json::Value::Array(
                    changes
                        .entries
                        .iter()
                        .map(|change| {
                            serde_json::json!({
                                "kind": serde_json::to_value(change.kind).unwrap(),
                                "old_path": change.old_path,
                                "path": change.path,
                                "item": change.item,
                            })
                        })
                        .collect(),
                ),
                vector["expected"][change_key]
            );
        }
    }

    #[test]
    fn interrupted_item_put_rolls_back_revision_head_and_receipt_after_reopen() {
        let directory = TestDirectory::new();
        let database = directory.path().join("interrupted-put.sqlite");
        drop(SqliteFileEntryReadProvider::open(&database).unwrap());

        run_ozmafs_crash_child(&database, "item_put");

        let mut reopened = SqliteFileEntryReadProvider::open(&database).unwrap();
        assert_eq!(
            reopened.get("alice", "partial", None),
            Err(PipeBrokerFault::NotFound)
        );
        let connection = reopened.connection.lock().unwrap();
        for (table, expected) in [
            ("revisions", 0),
            ("heads", 0),
            ("file_entries", 0),
            ("file_entry_changes", 0),
            ("receipts", 0),
        ] {
            let count: u64 = connection
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(count, expected, "unexpected recovered row count in {table}");
        }
    }

    #[test]
    fn ozmafs_open_rejects_schema_missing_owner_constraints_before_mutation() {
        let directory = TestDirectory::new();
        let database = directory.path().join("unconstrained.sqlite");
        let connection = Connection::open(&database).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE revisions(revision INTEGER,owner TEXT,item TEXT,digest TEXT,payload BLOB);
                 CREATE TABLE heads(owner TEXT,item TEXT,revision INTEGER);
                 CREATE TABLE receipts(owner TEXT,request_id TEXT,item TEXT,expected_revision INTEGER,digest TEXT,payload BLOB,result_revision INTEGER,current_revision INTEGER);
                 CREATE TABLE file_entries(entry_id INTEGER,owner TEXT,path TEXT,item TEXT);
                 CREATE TABLE file_entry_changes(owner TEXT,sequence INTEGER,kind TEXT,entry_id INTEGER,old_path TEXT,path TEXT,item TEXT,item_revision INTEGER,replaced_entry_id INTEGER);",
            )
            .unwrap();
        drop(connection);
        assert!(matches!(
            SqliteFileEntryReadProvider::open(&database),
            Err(PipeBrokerFault::Unavailable)
        ));
        let unchanged = Connection::open(&database).unwrap();
        let table_count: u64 = unchanged
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='table'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            table_count, 5,
            "failed open must not patch an unknown schema"
        );
    }

    #[test]
    fn ozmafs_open_rejects_foreign_key_orphan_without_mutation() {
        let directory = TestDirectory::new();
        let database = directory.path().join("foreign-key-orphan.sqlite");
        let mut provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        provider
            .seed_file_entry("alice", "/base/kept", "kept", b"old")
            .unwrap();
        drop(provider);

        let connection = Connection::open(&database).unwrap();
        connection
            .execute_batch(
                "PRAGMA foreign_keys=OFF;
                 INSERT INTO heads(owner,item,revision) VALUES('alice','orphan',999);",
            )
            .unwrap();
        drop(connection);

        assert!(matches!(
            SqliteFileEntryReadProvider::open(&database),
            Err(PipeBrokerFault::Unavailable)
        ));

        let unchanged = Connection::open(&database).unwrap();
        for (table, expected) in [
            ("revisions", 1),
            ("heads", 2),
            ("file_entries", 1),
            ("file_entry_changes", 1),
        ] {
            let count: u64 = unchanged
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(count, expected, "failed open changed {table} rows");
        }
        let orphan_revision: u64 = unchanged
            .query_row(
                "SELECT revision FROM heads WHERE owner='alice' AND item='orphan'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(orphan_revision, 999);
        let kept_revision: u64 = unchanged
            .query_row(
                "SELECT revision FROM heads WHERE owner='alice' AND item='kept'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(kept_revision, 1);
    }

    #[test]
    fn ozmafs_open_migrates_supported_legacy_receipt_columns_without_data_loss() {
        for (fixture, receipt_columns, receipt_insert, expected_receipts) in [
            (
                "legacy_receipts",
                "owner TEXT NOT NULL, request_id TEXT NOT NULL, item TEXT NOT NULL, \
                 expected_revision INTEGER NOT NULL, digest TEXT NOT NULL, payload BLOB NOT NULL, \
                 result_revision INTEGER, current_revision INTEGER, PRIMARY KEY(owner,request_id)",
                "INSERT INTO receipts(owner,request_id,item,expected_revision,digest,payload,result_revision,current_revision) \
                 VALUES('alice','put-once','doc',0,'receipt-digest',x'6e6577',1,1);",
                1,
            ),
            (
                "payload_bytes_receipts",
                "owner TEXT NOT NULL, request_id TEXT NOT NULL, item TEXT NOT NULL, \
                 expected_revision INTEGER NOT NULL, digest TEXT NOT NULL, payload BLOB NOT NULL, \
                 payload_bytes INTEGER NOT NULL DEFAULT 0, result_revision INTEGER, \
                 current_revision INTEGER, PRIMARY KEY(owner,request_id)",
                "INSERT INTO receipts(owner,request_id,item,expected_revision,digest,payload,payload_bytes,result_revision,current_revision) \
                 VALUES('alice','put-once','doc',0,'receipt-digest',x'6e6577',0,1,1);",
                1,
            ),
            (
                "partially_migrated_receipts",
                "owner TEXT NOT NULL, request_id TEXT NOT NULL, item TEXT NOT NULL, \
                 expected_revision INTEGER NOT NULL, digest TEXT NOT NULL, payload BLOB NOT NULL, \
                 payload_bytes INTEGER NOT NULL DEFAULT 0, result_revision INTEGER, \
                 current_revision INTEGER, outcome TEXT NOT NULL DEFAULT 'committed', \
                 PRIMARY KEY(owner,request_id)",
                "INSERT INTO receipts(owner,request_id,item,expected_revision,digest,payload,payload_bytes,result_revision,current_revision,outcome) \
                 VALUES('alice','put-once','doc',0,'receipt-digest',x'6e6577',0,1,1,'committed'); \
                 INSERT INTO receipts VALUES('alice','conflict-once','doc',1,'conflict-digest',x'',7,NULL,2,'conflict'); \
                 INSERT INTO receipts VALUES('alice','quota-once','doc',2,'quota-digest',x'',9,NULL,2,'quota_exceeded');",
                3,
            ),
        ] {
            let directory = TestDirectory::new();
            let database = directory.path().join(format!("{fixture}.sqlite"));
            let connection = Connection::open(&database).unwrap();
            connection
                .execute_batch(&format!(
                    "PRAGMA foreign_keys=ON;
                     CREATE TABLE revisions (
                       revision INTEGER PRIMARY KEY AUTOINCREMENT,
                       owner TEXT NOT NULL, item TEXT NOT NULL, digest TEXT NOT NULL,
                       payload BLOB NOT NULL, UNIQUE(owner,item,revision)
                     );
                     CREATE TABLE heads (
                       owner TEXT NOT NULL, item TEXT NOT NULL, revision INTEGER NOT NULL,
                       PRIMARY KEY(owner,item),
                       FOREIGN KEY(owner,item,revision) REFERENCES revisions(owner,item,revision)
                     );
                     CREATE TABLE receipts ({receipt_columns});
                     CREATE TABLE file_entries (
                       entry_id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL,
                       path TEXT NOT NULL, item TEXT NOT NULL, UNIQUE(owner,path),
                       UNIQUE(owner,entry_id), FOREIGN KEY(owner,item) REFERENCES heads(owner,item)
                     );
                     CREATE TABLE file_entry_changes (
                       owner TEXT NOT NULL, sequence INTEGER NOT NULL, kind TEXT NOT NULL,
                       entry_id INTEGER NOT NULL, old_path TEXT, path TEXT NOT NULL,
                       item TEXT NOT NULL, item_revision INTEGER NOT NULL, replaced_entry_id INTEGER,
                       PRIMARY KEY(owner,sequence),
                       FOREIGN KEY(owner,item,item_revision) REFERENCES revisions(owner,item,revision)
                     );
                     INSERT INTO revisions VALUES(1,'alice','doc','revision-digest',x'6f6c64');
                     INSERT INTO heads VALUES('alice','doc',1);
                     {receipt_insert}
                     INSERT INTO file_entries VALUES(1,'alice','/docs/doc','doc');"
                ))
                .unwrap();
            drop(connection);

            let provider = SqliteFileEntryReadProvider::open(&database).unwrap();
            let connection = provider.connection.lock().unwrap();
            let receipt: (Vec<u8>, u64, String, u64, u64) = connection
                .query_row(
                    "SELECT payload,payload_bytes,outcome,result_revision,current_revision \
                     FROM receipts WHERE owner='alice' AND request_id='put-once'",
                    [],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    },
                )
                .unwrap();
            assert_eq!(receipt, (b"new".to_vec(), 3, "committed".into(), 1, 1));
            if fixture == "partially_migrated_receipts" {
                let preserved: Vec<(String, u64)> = connection
                    .prepare(
                        "SELECT outcome,payload_bytes FROM receipts \
                         WHERE request_id IN ('conflict-once','quota-once') ORDER BY request_id",
                    )
                    .unwrap()
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap();
                assert_eq!(preserved, vec![("conflict".into(), 7), ("quota_exceeded".into(), 9)]);
            }
            for table in ["revisions", "heads", "receipts", "file_entries"] {
                let count: u64 = connection
                    .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                        row.get(0)
                    })
                    .unwrap();
                let expected = if table == "receipts" {
                    expected_receipts
                } else {
                    1
                };
                assert_eq!(count, expected, "migration lost a row from {fixture}.{table}");
            }
        }
    }

    #[test]
    fn interrupted_ozmafs_receipt_migration_reopens_and_backfills_receipt_bytes() {
        let directory = TestDirectory::new();
        let database = directory
            .path()
            .join("interrupted-receipt-migration.sqlite");
        let connection = Connection::open(&database).unwrap();
        connection
            .execute_batch(
                "PRAGMA foreign_keys=ON;
                 CREATE TABLE revisions (
                   revision INTEGER PRIMARY KEY AUTOINCREMENT,
                   owner TEXT NOT NULL, item TEXT NOT NULL, digest TEXT NOT NULL,
                   payload BLOB NOT NULL, UNIQUE(owner,item,revision)
                 );
                 CREATE TABLE heads (
                   owner TEXT NOT NULL, item TEXT NOT NULL, revision INTEGER NOT NULL,
                   PRIMARY KEY(owner,item),
                   FOREIGN KEY(owner,item,revision) REFERENCES revisions(owner,item,revision)
                 );
                 CREATE TABLE receipts (
                   owner TEXT NOT NULL, request_id TEXT NOT NULL, item TEXT NOT NULL,
                   expected_revision INTEGER NOT NULL, digest TEXT NOT NULL, payload BLOB NOT NULL,
                   result_revision INTEGER, current_revision INTEGER,
                   PRIMARY KEY(owner,request_id)
                 );
                 CREATE TABLE file_entries (
                   entry_id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL,
                   path TEXT NOT NULL, item TEXT NOT NULL, UNIQUE(owner,path),
                   UNIQUE(owner,entry_id), FOREIGN KEY(owner,item) REFERENCES heads(owner,item)
                 );
                 CREATE TABLE file_entry_changes (
                   owner TEXT NOT NULL, sequence INTEGER NOT NULL, kind TEXT NOT NULL,
                   entry_id INTEGER NOT NULL, old_path TEXT, path TEXT NOT NULL,
                   item TEXT NOT NULL, item_revision INTEGER NOT NULL, replaced_entry_id INTEGER,
                   PRIMARY KEY(owner,sequence),
                   FOREIGN KEY(owner,item,item_revision) REFERENCES revisions(owner,item,revision)
                 );
                 INSERT INTO revisions VALUES(1,'alice','doc','revision-digest',x'6f6c64');
                 INSERT INTO heads VALUES('alice','doc',1);
                 INSERT INTO receipts(owner,request_id,item,expected_revision,digest,payload,result_revision,current_revision)
                   VALUES('alice','put-once','doc',0,'receipt-digest',x'6e6577',1,1);
                 INSERT INTO file_entries VALUES(1,'alice','/docs/doc','doc');",
            )
            .unwrap();
        drop(connection);

        run_ozmafs_crash_child(&database, "receipt_migration");

        // The process died after ALTER TABLE but before the backfill. SQLite
        // must roll back both schema and data changes; a later open retries it.
        let mut reopened = SqliteFileEntryReadProvider::open(&database).unwrap();
        let receipt: (Vec<u8>, u64, String) = reopened
            .connection
            .lock()
            .unwrap()
            .query_row(
                "SELECT payload,payload_bytes,outcome FROM receipts \
                 WHERE owner='alice' AND request_id='put-once'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(receipt, (b"new".to_vec(), 3, "committed".into()));
        assert_eq!(reopened.lookup("alice", "/docs/doc").unwrap().item, "doc");
    }

    #[test]
    fn interrupted_ozmafs_outcome_migration_reopens_and_preserves_receipt_replay() {
        let directory = TestDirectory::new();
        let database = directory
            .path()
            .join("interrupted-receipt-outcome-migration.sqlite");
        let connection = Connection::open(&database).unwrap();
        connection
            .execute_batch(
                "PRAGMA foreign_keys=ON;
                 CREATE TABLE revisions (
                   revision INTEGER PRIMARY KEY AUTOINCREMENT,
                   owner TEXT NOT NULL, item TEXT NOT NULL, digest TEXT NOT NULL,
                   payload BLOB NOT NULL, UNIQUE(owner,item,revision)
                 );
                 CREATE TABLE heads (
                   owner TEXT NOT NULL, item TEXT NOT NULL, revision INTEGER NOT NULL,
                   PRIMARY KEY(owner,item),
                   FOREIGN KEY(owner,item,revision) REFERENCES revisions(owner,item,revision)
                 );
                 CREATE TABLE receipts (
                   owner TEXT NOT NULL, request_id TEXT NOT NULL, item TEXT NOT NULL,
                   expected_revision INTEGER NOT NULL, digest TEXT NOT NULL, payload BLOB NOT NULL,
                   payload_bytes INTEGER NOT NULL DEFAULT 0, result_revision INTEGER,
                   current_revision INTEGER, PRIMARY KEY(owner,request_id)
                 );
                 CREATE TABLE file_entries (
                   entry_id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL,
                   path TEXT NOT NULL, item TEXT NOT NULL, UNIQUE(owner,path),
                   UNIQUE(owner,entry_id), FOREIGN KEY(owner,item) REFERENCES heads(owner,item)
                 );
                 CREATE TABLE file_entry_changes (
                   owner TEXT NOT NULL, sequence INTEGER NOT NULL, kind TEXT NOT NULL,
                   entry_id INTEGER NOT NULL, old_path TEXT, path TEXT NOT NULL,
                   item TEXT NOT NULL, item_revision INTEGER NOT NULL, replaced_entry_id INTEGER,
                   PRIMARY KEY(owner,sequence),
                   FOREIGN KEY(owner,item,item_revision) REFERENCES revisions(owner,item,revision)
                 );
                 INSERT INTO revisions VALUES(1,'alice','doc',
                   '11507a0e2f5e69d5dfa40a62a1bd7b6ee57e6bcd85c67c9b8431b36fff21c437',x'6e6577');
                 INSERT INTO heads VALUES('alice','doc',1);
                 INSERT INTO receipts(owner,request_id,item,expected_revision,digest,payload,
                                      payload_bytes,result_revision,current_revision)
                   VALUES('alice','put-once','doc',0,
                     '11507a0e2f5e69d5dfa40a62a1bd7b6ee57e6bcd85c67c9b8431b36fff21c437',
                     x'6e6577',0,1,1);
                 INSERT INTO file_entries VALUES(1,'alice','/docs/doc','doc');",
            )
            .unwrap();
        drop(connection);

        run_ozmafs_crash_child(&database, "receipt_outcome_migration");

        // The child died with ALTER TABLE still inside the migration
        // transaction. Reopening the raw database proves SQLite rolled back
        // that schema edit and left the old receipt bytes intact for retry.
        let interrupted = Connection::open(&database).unwrap();
        let columns: std::collections::BTreeSet<String> = interrupted
            .prepare("PRAGMA table_info(receipts)")
            .unwrap()
            .query_map([], |row| row.get(1))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(columns.contains("payload_bytes"));
        assert!(!columns.contains("outcome"));
        let before_retry: (Vec<u8>, u64, Option<u64>) = interrupted
            .query_row(
                "SELECT payload,payload_bytes,result_revision FROM receipts \
                 WHERE owner='alice' AND request_id='put-once'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(before_retry, (b"new".to_vec(), 0, Some(1)));
        drop(interrupted);

        let mut reopened = SqliteFileEntryReadProvider::open(&database).unwrap();
        let receipt: (Vec<u8>, u64, String, Option<u64>, Option<u64>) = reopened
            .connection
            .lock()
            .unwrap()
            .query_row(
                "SELECT payload,payload_bytes,outcome,result_revision,current_revision \
                 FROM receipts WHERE owner='alice' AND request_id='put-once'",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            receipt,
            (b"new".to_vec(), 3, "committed".into(), Some(1), Some(1))
        );
        assert_eq!(
            reopened.put("alice", "doc", "put-once", 0, b"new").unwrap(),
            ItemPutReceipt {
                request_id: "put-once".into(),
                revision: Some(1),
                outcome: ItemPutOutcome::Committed,
            }
        );
        assert_eq!(
            reopened.put("alice", "doc", "put-once", 0, b"different"),
            Err(PipeBrokerFault::Conflict)
        );
        assert_eq!(reopened.get("alice", "doc", None).unwrap().bytes, b"new");
    }

    #[test]
    fn signed_named_pipe_ozmafs_get_put_share_the_durable_provider() {
        let settings_database = TestDatabase::new();
        let ozmafs_directory = TestDirectory::new();
        let ozmafs_database = ozmafs_directory.path().join("ozmafs.sqlite");
        let mut authorized = session("app-instance-ozmafs-pipe-e2e", false);
        authorized.allowed_operations = BTreeSet::from([7, 8]);
        authorized.granted_capabilities = BTreeSet::from([
            ozmaos_core_runtime_services::item_store::ITEM_GET_CAPABILITY.to_owned(),
            ozmaos_core_runtime_services::item_store::ITEM_PUT_CAPABILITY.to_owned(),
        ]);
        let entry = current_process_catalog_entry(authorized);
        let (authority, _catalog_directory) = signed_test_catalog_authority(entry);
        let pipe_name = format!(
            r"\\.\pipe\ozmaos-ozmafs-get-put-e2e-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let bridge = CoreServicesRuntimeBridge::open_sqlite_with_ozmafs(
            settings_database.path(),
            &ozmafs_database,
            HealthSnapshot {
                supervisor_generation: 1,
                desired_workloads: 0,
                workload_backend: "unconfigured".into(),
            },
        )
        .unwrap();
        let server = spawn_signed_core_file_entry_server_with_lost_reply(
            pipe_name.clone(),
            authority,
            bridge,
            3,
        );

        let put_payload = json!({"item":"note","bytes":[111,107],"expected_revision":0});
        let committed_request_id = pipe_request_id(8, &put_payload);
        named_pipe_send_then_drop(&pipe_name, 8, put_payload.clone());
        // The first client closes without receiving the post-commit reply.
        // The exact request ID/content then retries through the live handler.
        let put = named_pipe_exchange(&pipe_name, 8, put_payload);
        assert_eq!(put["request_id"], committed_request_id);
        assert_eq!(put["result"]["Ok"]["revision"], 1);
        assert_eq!(put["result"]["Ok"]["outcome"], "committed");
        let get = named_pipe_exchange(&pipe_name, 7, json!({"item":"note","revision":null}));
        assert_eq!(get["result"]["Ok"]["revision"], 1);
        assert_eq!(get["result"]["Ok"]["bytes"], json!([111, 107]));
        server.join().unwrap();
    }

    #[test]
    fn signed_named_pipe_ozmafs_authorization_denials_precede_provider_access() {
        let settings_database = TestDatabase::new();
        let provider = SqliteFileEntryReadProvider::in_memory().unwrap();
        let mut authorized = session("app-instance-ozmafs-denials", false);
        authorized.allowed_operations = BTreeSet::from([7, 8]);
        authorized.granted_capabilities = BTreeSet::from([
            ozmaos_core_runtime_services::item_store::ITEM_GET_CAPABILITY.to_owned(),
            ozmaos_core_runtime_services::item_store::ITEM_PUT_CAPABILITY.to_owned(),
        ]);

        // Establish that the provider is reached for an authorized request.
        let missing = signed_file_entry_exchange(
            settings_database.path(),
            provider.clone(),
            authorized.clone(),
            7,
            json!({"item":"missing","revision":null}),
        );
        assert_eq!(missing["result"]["Err"], "not_found");
        assert_eq!(provider.query_count(), 1);

        let mut missing_read_capability = authorized.clone();
        missing_read_capability
            .granted_capabilities
            .remove(ozmaos_core_runtime_services::item_store::ITEM_GET_CAPABILITY);
        let denied_get = signed_file_entry_exchange(
            settings_database.path(),
            provider.clone(),
            missing_read_capability,
            7,
            json!({"item":"missing","revision":null}),
        );
        assert_eq!(denied_get["result"]["Err"], "denied");
        assert_eq!(provider.query_count(), 1);

        let mut missing_write_capability = authorized.clone();
        missing_write_capability
            .granted_capabilities
            .remove(ozmaos_core_runtime_services::item_store::ITEM_PUT_CAPABILITY);
        let denied_put = signed_file_entry_exchange(
            settings_database.path(),
            provider.clone(),
            missing_write_capability,
            8,
            json!({"item":"note","bytes":[1],"expected_revision":0}),
        );
        assert_eq!(denied_put["result"]["Err"], "denied");
        assert_eq!(provider.query_count(), 1);

        let mut missing_put_operation = authorized;
        missing_put_operation.allowed_operations.remove(&8);
        let denied_operation = signed_file_entry_exchange(
            settings_database.path(),
            provider.clone(),
            missing_put_operation,
            8,
            json!({"item":"note","bytes":[1],"expected_revision":0}),
        );
        assert_eq!(denied_operation["result"]["Err"], "denied");
        assert_eq!(provider.query_count(), 1);
    }

    #[test]
    fn signed_named_pipe_committed_feed_routes_with_owner_scope_and_read_grant() {
        let settings_database = TestDatabase::new();
        let provider = SqliteFileEntryReadProvider::in_memory().unwrap();
        let mut provider_writer = provider.clone();
        provider_writer
            .put("foreign-owner", "secret", "put-foreign", 0, b"secret")
            .unwrap();
        provider_writer
            .put("owner-sqlite-test", "note", "put-feed", 0, b"payload")
            .unwrap();

        let mut authorized = session("app-instance-committed-feed", false);
        authorized.allowed_operations.insert(14);
        authorized
            .granted_capabilities
            .insert(ozmaos_core_runtime_services::item_store::ITEM_GET_CAPABILITY.to_owned());
        let response = signed_file_entry_exchange(
            settings_database.path(),
            provider.clone(),
            authorized,
            14,
            json!({"after_sequence":0,"limit":8}),
        );
        assert_eq!(
            response["result"]["Ok"],
            json!({
                "entries":[{
                    "sequence":1,
                    "item":"note",
                    "revision":2,
                    "digest":format!("{:x}", Sha256::digest(b"payload")),
                    "bytes":7
                }],
                "next_sequence":1,
                "has_more":false
            })
        );
        assert_eq!(provider.query_count(), 1);

        let mut missing_read = session("app-instance-committed-feed-no-read", false);
        missing_read.allowed_operations.insert(14);
        let denied = signed_file_entry_exchange(
            settings_database.path(),
            provider.clone(),
            missing_read,
            14,
            json!({"after_sequence":0,"limit":8}),
        );
        assert_eq!(denied["result"]["Err"], "denied");
        assert_eq!(
            provider.query_count(),
            1,
            "denial must precede provider access"
        );

        let mut missing_operation = session("app-instance-committed-feed-no-operation", false);
        missing_operation
            .granted_capabilities
            .insert(ozmaos_core_runtime_services::item_store::ITEM_GET_CAPABILITY.to_owned());
        let denied = signed_file_entry_exchange(
            settings_database.path(),
            provider.clone(),
            missing_operation,
            14,
            json!({"after_sequence":0,"limit":8}),
        );
        assert_eq!(denied["result"]["Err"], "denied");
        assert_eq!(
            provider.query_count(),
            1,
            "missing op grant must precede provider access"
        );

        let mut invalid_cursor = session("app-instance-committed-feed-cursor", false);
        invalid_cursor.allowed_operations.insert(14);
        invalid_cursor
            .granted_capabilities
            .insert(ozmaos_core_runtime_services::item_store::ITEM_GET_CAPABILITY.to_owned());
        let invalid = signed_file_entry_exchange(
            settings_database.path(),
            provider.clone(),
            invalid_cursor,
            14,
            json!({"after_sequence":2,"limit":8}),
        );
        assert_eq!(invalid["result"]["Err"], "invalid_request");
        assert_eq!(provider.query_count(), 2);
    }

    #[test]
    fn committed_feed_is_unavailable_without_an_explicit_provider() {
        let settings_database = TestDatabase::new();
        let mut authorized = session("app-instance-committed-feed-unavailable", false);
        authorized.allowed_operations.insert(14);
        authorized
            .granted_capabilities
            .insert(ozmaos_core_runtime_services::item_store::ITEM_GET_CAPABILITY.to_owned());
        let entry = current_process_catalog_entry(authorized);
        let (authority, _catalog_directory) = signed_test_catalog_authority(entry);
        let pipe_name = format!(
            r"\\.\pipe\ozmaos-committed-feed-unavailable-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let bridge = CoreServicesRuntimeBridge::open_sqlite(
            settings_database.path(),
            HealthSnapshot {
                supervisor_generation: 1,
                desired_workloads: 0,
                workload_backend: "unconfigured".into(),
            },
        )
        .unwrap();
        let server = spawn_signed_core_file_entry_server(pipe_name.clone(), authority, bridge, 1);
        let response = named_pipe_exchange(&pipe_name, 14, json!({"after_sequence":0,"limit":8}));
        server.join().unwrap();
        assert_eq!(response["result"]["Err"], "unavailable");
    }

    #[test]
    fn windows_ozmafs_item_quota_is_terminal_and_receipt_replayable() {
        let mut provider = SqliteFileEntryReadProvider::in_memory().unwrap();
        {
            let mut connection = provider.connection.lock().unwrap();
            connection.execute_batch("PRAGMA query_only=OFF;").unwrap();
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            for revision in 1..=WINDOWS_OZMAFS_MAX_ITEMS {
                let item = format!("i{revision}");
                transaction.execute(
                    "INSERT INTO revisions(revision,owner,item,digest,payload) VALUES(?1,'alice',?2,'d',x'01')",
                    params![revision, item],
                ).unwrap();
                transaction
                    .execute(
                        "INSERT INTO heads(owner,item,revision) VALUES('alice',?1,?2)",
                        params![item, revision],
                    )
                    .unwrap();
            }
            transaction.commit().unwrap();
            connection.execute_batch("PRAGMA query_only=ON;").unwrap();
        }
        let first = provider
            .put("alice", "over-limit", "quota-request", 0, b"new")
            .unwrap();
        assert_eq!(first.outcome, ItemPutOutcome::QuotaExceeded);
        assert_eq!(
            provider
                .put("alice", "over-limit", "quota-request", 0, b"new")
                .unwrap(),
            first
        );
        assert_eq!(
            provider.get("alice", "over-limit", None),
            Err(PipeBrokerFault::NotFound)
        );
    }

    #[test]
    fn windows_ozmafs_revision_quota_is_terminal_and_receipt_replayable_after_reopen() {
        let directory = TestDirectory::new();
        let database = directory.path().join("revision-cap.sqlite");
        let mut provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        {
            let mut connection = provider.connection.lock().unwrap();
            connection.execute_batch("PRAGMA query_only=OFF;").unwrap();
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            for revision in 1..=WINDOWS_OZMAFS_MAX_REVISIONS {
                let item = format!("revision-item-{:04}", (revision - 1) / 4);
                let payload = revision.to_be_bytes();
                let digest = format!("{:x}", Sha256::digest(payload));
                transaction
                    .execute(
                        "INSERT INTO revisions(revision,owner,item,digest,payload) VALUES(?1,'alice',?2,?3,?4)",
                        params![revision, item, digest, payload.as_slice()],
                    )
                    .unwrap();
                transaction
                    .execute(
                        "INSERT INTO heads(owner,item,revision) VALUES('alice',?1,?2) \
                         ON CONFLICT(owner,item) DO UPDATE SET revision=excluded.revision",
                        params![item, revision],
                    )
                    .unwrap();
            }
            transaction.commit().unwrap();
            connection.execute_batch("PRAGMA query_only=ON;").unwrap();
        }

        let item = "revision-item-0000";
        let mut put = || provider.put("alice", item, "revision-cap-request", 4, b"over-limit");
        let first = put().unwrap();
        assert_eq!(first.outcome, ItemPutOutcome::QuotaExceeded);
        assert_eq!(first.revision, None);
        assert_eq!(put().unwrap(), first);
        assert_eq!(provider.get("alice", item, None).unwrap().revision, 4);
        {
            let connection = provider.connection.lock().unwrap();
            assert_eq!(
                connection
                    .query_row("SELECT count(*) FROM revisions", [], |row| row
                        .get::<_, u64>(0))
                    .unwrap(),
                WINDOWS_OZMAFS_MAX_REVISIONS
            );
            assert_eq!(
                connection
                    .query_row(
                        "SELECT revision FROM heads WHERE owner='alice' AND item=?1",
                        [item],
                        |row| row.get::<_, u64>(0),
                    )
                    .unwrap(),
                4
            );
        }
        drop(provider);

        let mut reopened = SqliteFileEntryReadProvider::open(&database).unwrap();
        assert_eq!(
            reopened
                .put("alice", item, "revision-cap-request", 4, b"over-limit")
                .unwrap(),
            first
        );
        assert_eq!(reopened.get("alice", item, None).unwrap().revision, 4);
        let connection = reopened.connection.lock().unwrap();
        assert_eq!(
            connection
                .query_row("SELECT count(*) FROM revisions", [], |row| row
                    .get::<_, u64>(0))
                .unwrap(),
            WINDOWS_OZMAFS_MAX_REVISIONS
        );
        assert_eq!(
            connection
                .query_row(
                    "SELECT revision FROM heads WHERE owner='alice' AND item=?1",
                    [item],
                    |row| row.get::<_, u64>(0),
                )
                .unwrap(),
            4
        );
        assert_eq!(
            connection
                .query_row("SELECT count(*) FROM receipts", [], |row| row
                    .get::<_, u64>(0))
                .unwrap(),
            1
        );
    }

    #[test]
    fn windows_ozmafs_receipt_capacity_matches_shared_vector_and_retries_after_reclaim() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/ozmafs-receipt-capacity-v1.json"
        ))
        .unwrap();
        assert_eq!(
            vector["receipt_capacity"].as_u64(),
            Some(WINDOWS_OZMAFS_MAX_RECEIPTS)
        );
        let owner = vector["scope"]["owner"].as_str().unwrap();
        let item = vector["scope"]["item"].as_str().unwrap();
        let seed = &vector["seed_commit"];
        let unseen = &vector["unseen_put"];
        let decode = |field: &serde_json::Value| {
            field
                .as_str()
                .unwrap()
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let directory = TestDirectory::new();
        let database = directory.path().join("receipt-capacity.sqlite");
        let mut provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        let committed = provider
            .put(
                owner,
                item,
                seed["request_id"].as_str().unwrap(),
                0,
                &decode(&seed["payload_hex"]),
            )
            .unwrap();
        assert_eq!(committed.outcome, ItemPutOutcome::Committed);
        assert_eq!(committed.revision, Some(1));

        {
            let mut connection = provider.connection.lock().unwrap();
            connection.execute_batch("PRAGMA query_only=OFF;").unwrap();
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            let fixture = &vector["fixture_receipts"];
            for index in 0..fixture["count"].as_u64().unwrap() {
                let request_id =
                    format!("{}{index}", fixture["request_id_prefix"].as_str().unwrap());
                transaction.execute(
                    "INSERT INTO receipts(owner,request_id,item,expected_revision,digest,payload,payload_bytes,result_revision,current_revision,outcome) VALUES(?1,?2,'fixture',0,'fixture-digest',x'',0,NULL,0,'conflict')",
                    params![owner, request_id],
                ).unwrap();
            }
            transaction.commit().unwrap();
            connection.execute_batch("PRAGMA query_only=ON;").unwrap();
        }
        let read_state = |provider: &SqliteFileEntryReadProvider| {
            let connection = provider.connection.lock().unwrap();
            let revision_rows = connection
                .query_row("SELECT count(*) FROM revisions", [], |row| {
                    row.get::<_, u64>(0)
                })
                .unwrap();
            let revision_payload_bytes = connection
                .query_row(
                    "SELECT COALESCE(sum(length(payload)),0) FROM revisions",
                    [],
                    |row| row.get::<_, u64>(0),
                )
                .unwrap();
            let head_rows = connection
                .query_row("SELECT count(*) FROM heads", [], |row| row.get::<_, u64>(0))
                .unwrap();
            let head_revision = connection
                .query_row(
                    "SELECT revision FROM heads WHERE owner=?1 AND item=?2",
                    params![owner, item],
                    |row| row.get::<_, u64>(0),
                )
                .unwrap();
            let receipt_rows = connection
                .query_row("SELECT count(*) FROM receipts", [], |row| {
                    row.get::<_, u64>(0)
                })
                .unwrap();
            let receipt_payload_bytes = connection
                .query_row(
                    "SELECT COALESCE(sum(payload_bytes),0) FROM receipts",
                    [],
                    |row| row.get::<_, u64>(0),
                )
                .unwrap();
            (
                revision_rows,
                revision_payload_bytes,
                head_rows,
                head_revision,
                receipt_rows,
                receipt_payload_bytes,
            )
        };
        let full_state = read_state(&provider);
        let full_expected = &vector["full_state"];
        assert_eq!(
            (full_state.4, full_state.2, full_state.0, full_state.1),
            (
                full_expected["receipt_count"].as_u64().unwrap(),
                full_expected["item_count"].as_u64().unwrap(),
                full_expected["revision_count"].as_u64().unwrap(),
                full_expected["stored_payload_bytes"].as_u64().unwrap(),
            )
        );
        assert_eq!(vector["denial_state_unchanged"], true);
        assert_eq!(
            provider
                .put(
                    owner,
                    item,
                    seed["request_id"].as_str().unwrap(),
                    0,
                    &decode(&seed["payload_hex"])
                )
                .unwrap(),
            committed
        );
        assert_eq!(
            provider.put(
                owner,
                unseen["item"].as_str().unwrap(),
                unseen["request_id"].as_str().unwrap(),
                0,
                &decode(&unseen["payload_hex"])
            ),
            Err(PipeBrokerFault::ResourceExhausted)
        );
        assert_eq!(read_state(&provider), full_state);
        assert_eq!(
            provider.get(owner, item, None).unwrap().bytes,
            decode(&seed["payload_hex"])
        );
        assert_eq!(
            provider.get(owner, unseen["item"].as_str().unwrap(), None),
            Err(PipeBrokerFault::NotFound)
        );
        drop(provider);

        let mut reopened = SqliteFileEntryReadProvider::open(&database).unwrap();
        assert_eq!(
            reopened
                .put(
                    owner,
                    item,
                    seed["request_id"].as_str().unwrap(),
                    0,
                    &decode(&seed["payload_hex"])
                )
                .unwrap(),
            committed
        );
        assert_eq!(
            reopened.put(
                owner,
                unseen["item"].as_str().unwrap(),
                unseen["request_id"].as_str().unwrap(),
                0,
                &decode(&unseen["payload_hex"])
            ),
            Err(PipeBrokerFault::ResourceExhausted)
        );
        assert_eq!(read_state(&reopened), full_state);
        assert_eq!(
            reopened.get(owner, item, None).unwrap().bytes,
            decode(&seed["payload_hex"])
        );
        assert_eq!(
            reopened.get(owner, unseen["item"].as_str().unwrap(), None),
            Err(PipeBrokerFault::NotFound)
        );

        let reclaim_id = vector["reclaim_fixture_request_id"].as_str().unwrap();
        {
            let connection = reopened.connection.lock().unwrap();
            connection.execute_batch("PRAGMA query_only=OFF;").unwrap();
            connection
                .execute(
                    "DELETE FROM receipts WHERE owner=?1 AND request_id=?2",
                    params![owner, reclaim_id],
                )
                .unwrap();
            connection.execute_batch("PRAGMA query_only=ON;").unwrap();
        }
        let reclaimed_state = read_state(&reopened);
        let reclaimed_expected = &vector["reclaimed_state"];
        assert_eq!(
            (
                reclaimed_state.4,
                reclaimed_state.2,
                reclaimed_state.0,
                reclaimed_state.1
            ),
            (
                reclaimed_expected["receipt_count"].as_u64().unwrap(),
                reclaimed_expected["item_count"].as_u64().unwrap(),
                reclaimed_expected["revision_count"].as_u64().unwrap(),
                reclaimed_expected["stored_payload_bytes"].as_u64().unwrap(),
            )
        );
        let recovered = reopened
            .put(
                owner,
                unseen["item"].as_str().unwrap(),
                unseen["request_id"].as_str().unwrap(),
                0,
                &decode(&unseen["payload_hex"]),
            )
            .unwrap();
        assert_eq!(recovered.outcome, ItemPutOutcome::Committed);
        assert_eq!(
            recovered.revision,
            Some(
                vector["unseen_put"]["post_reclaim_revision"]
                    .as_u64()
                    .unwrap()
            )
        );
        assert_eq!(
            reopened
                .get(owner, unseen["item"].as_str().unwrap(), None)
                .unwrap()
                .bytes,
            decode(&unseen["payload_hex"])
        );
        let post_reclaim_state = read_state(&reopened);
        let post_reclaim_expected = &vector["post_reclaim_state"];
        assert_eq!(
            (
                post_reclaim_state.4,
                post_reclaim_state.2,
                post_reclaim_state.0,
                post_reclaim_state.1
            ),
            (
                post_reclaim_expected["receipt_count"].as_u64().unwrap(),
                post_reclaim_expected["item_count"].as_u64().unwrap(),
                post_reclaim_expected["revision_count"].as_u64().unwrap(),
                post_reclaim_expected["stored_payload_bytes"]
                    .as_u64()
                    .unwrap(),
            )
        );
    }

    #[test]
    fn windows_ozmafs_logical_byte_capacity_matches_shared_vector_after_reopen() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/ozmafs-byte-capacity-v1.json"
        ))
        .unwrap();
        let owner = vector["scope"]["owner"].as_str().unwrap();
        let decode = |hex: &str| {
            hex.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let directory = TestDirectory::new();
        let database = directory.path().join("byte-capacity.sqlite");
        let mut provider = SqliteFileEntryReadProvider::open(&database).unwrap();
        provider.logical_payload_limit = vector["logical_byte_limit"].as_u64().unwrap();
        for commit in vector["commits"].as_array().unwrap() {
            let response = provider
                .put(
                    owner,
                    vector["scope"]["item"].as_str().unwrap(),
                    commit["request_id"].as_str().unwrap(),
                    commit["expected_revision"].as_u64().unwrap(),
                    &decode(commit["payload_hex"].as_str().unwrap()),
                )
                .unwrap();
            assert_eq!(response.outcome, ItemPutOutcome::Committed);
        }
        let conflict = &vector["conflict_put"];
        let conflict_response = provider
            .put(
                owner,
                vector["scope"]["item"].as_str().unwrap(),
                conflict["request_id"].as_str().unwrap(),
                conflict["expected_revision"].as_u64().unwrap(),
                &decode(conflict["payload_hex"].as_str().unwrap()),
            )
            .unwrap();
        assert!(matches!(
            conflict_response.outcome,
            ItemPutOutcome::Conflict {
                current_revision: 2
            }
        ));
        let overflow = &vector["overflow_put"];
        let denied = provider
            .put(
                owner,
                overflow["item"].as_str().unwrap(),
                overflow["request_id"].as_str().unwrap(),
                0,
                &decode(overflow["payload_hex"].as_str().unwrap()),
            )
            .unwrap();
        assert_eq!(denied.outcome, ItemPutOutcome::QuotaExceeded);
        let state = |provider: &SqliteFileEntryReadProvider| {
            let connection = provider.connection.lock().unwrap();
            let revision_count = connection
                .query_row("SELECT count(*) FROM revisions", [], |r| r.get::<_, u64>(0))
                .unwrap();
            let revision_bytes = connection
                .query_row(
                    "SELECT COALESCE(sum(length(payload)),0) FROM revisions",
                    [],
                    |r| r.get::<_, u64>(0),
                )
                .unwrap();
            let receipt_count = connection
                .query_row("SELECT count(*) FROM receipts", [], |r| r.get::<_, u64>(0))
                .unwrap();
            let receipt_bytes = connection
                .query_row(
                    "SELECT COALESCE(sum(payload_bytes),0) FROM receipts",
                    [],
                    |r| r.get::<_, u64>(0),
                )
                .unwrap();
            (revision_count, revision_bytes, receipt_count, receipt_bytes)
        };
        assert_eq!(state(&provider), (2, 6, 4, 9));
        drop(provider);
        let mut reopened = SqliteFileEntryReadProvider::open(&database).unwrap();
        reopened.logical_payload_limit = vector["logical_byte_limit"].as_u64().unwrap();
        let replay = reopened
            .put(
                owner,
                overflow["item"].as_str().unwrap(),
                overflow["request_id"].as_str().unwrap(),
                0,
                &decode(overflow["payload_hex"].as_str().unwrap()),
            )
            .unwrap();
        assert_eq!(replay, denied);
        assert_eq!(state(&reopened), (2, 6, 4, 9));
    }

    fn spawn_signed_core_file_entry_server<F>(
        pipe_name: String,
        authority: SignedCatalogSessionAuthority,
        mut bridge: CoreServicesRuntimeBridge<SqlitePrivateSettingsBackend, F>,
        requests: usize,
    ) -> thread::JoinHandle<()>
    where
        F: FileEntryReadProvider
            + FileEntryMutationProvider
            + ItemStoreProvider
            + ItemCommittedFeedProvider
            + Clone
            + Send
            + 'static,
    {
        thread::spawn(move || {
            let sddl: Vec<u16> = "D:P(A;;GA;;;WD)".encode_utf16().chain(Some(0)).collect();
            let mut descriptor = null_mut();
            assert_ne!(
                unsafe {
                    ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        sddl.as_ptr(),
                        SDDL_REVISION_1,
                        &mut descriptor,
                        null_mut(),
                    )
                },
                0
            );
            let _descriptor = SecurityDescriptorAllocation(descriptor);
            let descriptor = unsafe { &mut *descriptor.cast::<SECURITY_DESCRIPTOR>() };
            let mut security =
                unsafe { ServicePipeSecurity::from_raw_descriptor(descriptor).unwrap() };
            for _ in 0..requests {
                serve_pipe_request(&pipe_name, &authority, &mut security, &mut bridge);
            }
        })
    }

    fn spawn_signed_core_file_entry_server_with_lost_reply(
        pipe_name: String,
        authority: SignedCatalogSessionAuthority,
        mut bridge: CoreServicesRuntimeBridge<
            SqlitePrivateSettingsBackend,
            DevelopmentSqliteFileEntryReadProvider,
        >,
        requests: usize,
    ) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            let sddl: Vec<u16> = "D:P(A;;GA;;;WD)".encode_utf16().chain(Some(0)).collect();
            let mut descriptor = null_mut();
            assert_ne!(
                unsafe {
                    ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        sddl.as_ptr(),
                        SDDL_REVISION_1,
                        &mut descriptor,
                        null_mut(),
                    )
                },
                0
            );
            let _descriptor = SecurityDescriptorAllocation(descriptor);
            let descriptor = unsafe { &mut *descriptor.cast::<SECURITY_DESCRIPTOR>() };
            let mut security =
                unsafe { ServicePipeSecurity::from_raw_descriptor(descriptor).unwrap() };
            for _ in 0..requests {
                let connection = create_and_accept_authorized_pipe_with_timeout(
                    &pipe_name,
                    &mut security,
                    &authority,
                    Duration::from_secs(5),
                )
                .unwrap();
                // A client that closes after sending may make the response
                // write fail. The request handler has already returned, so
                // keep serving to allow the client to retry its receipt.
                let _ = connection.serve_one_request_with_bridge(
                    Instant::now() + Duration::from_secs(5),
                    &mut bridge,
                );
            }
        })
    }

    fn signed_file_entry_exchange(
        database_path: &Path,
        provider: DevelopmentSqliteFileEntryReadProvider,
        authorized: AuthorizedWindowsSession,
        operation: u32,
        payload: Value,
    ) -> Value {
        let entry = current_process_catalog_entry(authorized);
        let (authority, _catalog_directory) = signed_test_catalog_authority(entry);
        let pipe_name = format!(
            r"\\.\pipe\ozmaos-file-entry-e2e-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let bridge = CoreServicesRuntimeBridge::open_sqlite_with_file_entry_read_provider(
            database_path,
            HealthSnapshot {
                supervisor_generation: 4,
                desired_workloads: 0,
                workload_backend: "unconfigured".into(),
            },
            provider,
        )
        .unwrap();
        let server = spawn_signed_core_file_entry_server(pipe_name.clone(), authority, bridge, 1);
        let response = named_pipe_exchange(&pipe_name, operation, payload);
        server.join().unwrap();
        response
    }

    fn workload_get_session() -> AuthorizedWindowsSession {
        AuthorizedWindowsSession::new(
            AppSessionContext {
                app_instance: "dashboard-instance-e2e".into(),
                session: "dashboard-session-e2e".into(),
                owner: "dashboard-owner-e2e".into(),
                artifact_sha256: Some("a".repeat(64)),
                session_log_limits: None,
                settings: None,
            },
            BTreeSet::from([
                ozmaos_core_runtime_services::workload_get::WORKLOAD_GET_CAPABILITY.to_owned(),
            ]),
            BTreeSet::from([3]),
        )
        .unwrap()
    }

    fn spawn_signed_core_workload_get_server(
        pipe_name: String,
        authority: SignedCatalogSessionAuthority,
        mut bridge: CoreServicesRuntimeBridge<SqlitePrivateSettingsBackend>,
        requests: usize,
    ) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            let sddl: Vec<u16> = "D:P(A;;GA;;;WD)".encode_utf16().chain(Some(0)).collect();
            let mut descriptor = null_mut();
            assert_ne!(
                unsafe {
                    ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        sddl.as_ptr(),
                        SDDL_REVISION_1,
                        &mut descriptor,
                        null_mut(),
                    )
                },
                0
            );
            let _descriptor = SecurityDescriptorAllocation(descriptor);
            let descriptor = unsafe { &mut *descriptor.cast::<SECURITY_DESCRIPTOR>() };
            let mut security =
                unsafe { ServicePipeSecurity::from_raw_descriptor(descriptor).unwrap() };
            for _ in 0..requests {
                serve_pipe_request(&pipe_name, &authority, &mut security, &mut bridge);
            }
        })
    }

    fn signed_workload_get_exchange(
        database_path: &Path,
        factory: DevelopmentWindowsSelfWorkloadGetProviderFactory,
        authorized: AuthorizedWindowsSession,
        operation: u32,
        payload: Value,
    ) -> Value {
        let entry = current_process_catalog_entry(authorized);
        let (authority, _catalog_directory) = signed_test_catalog_authority(entry);
        let pipe_name = format!(
            r"\\.\pipe\ozmaos-workload-get-e2e-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let bridge = CoreServicesRuntimeBridge::open_sqlite(
            database_path,
            HealthSnapshot {
                supervisor_generation: 4,
                desired_workloads: 1,
                workload_backend: "native_process_observed_only".into(),
            },
        )
        .unwrap()
        .with_workload_get_provider_factory(factory);
        let server = spawn_signed_core_workload_get_server(pipe_name.clone(), authority, bridge, 1);
        let response = named_pipe_exchange(&pipe_name, operation, payload);
        server.join().unwrap();
        response
    }

    fn workload_lifecycle_session() -> AuthorizedWindowsSession {
        AuthorizedWindowsSession::new(
            AppSessionContext {
                app_instance: "dashboard-instance-lifecycle-e2e".into(),
                session: "dashboard-session-lifecycle-e2e".into(),
                owner: "dashboard-owner-lifecycle-e2e".into(),
                artifact_sha256: None,
                session_log_limits: None,
                settings: None,
            },
            BTreeSet::from([
                ozmaos_core_runtime_services::workload_get::WORKLOAD_GET_CAPABILITY.to_owned(),
                ozmaos_core_runtime_services::WORKLOAD_SUBMIT_CAPABILITY.to_owned(),
                ozmaos_core_runtime_services::WORKLOAD_STOP_CAPABILITY.to_owned(),
            ]),
            BTreeSet::from([2, 3, 4]),
        )
        .unwrap()
    }

    fn signed_workload_lifecycle_exchange(
        database_path: &Path,
        manager: WindowsWorkloadProcessManager,
        authorized: AuthorizedWindowsSession,
        requests: &[(u32, Value)],
    ) -> Vec<Value> {
        let entry = current_process_catalog_entry(authorized);
        let (authority, _catalog_directory) = signed_test_catalog_authority(entry);
        let pipe_name = format!(
            r"\\.\pipe\ozmaos-workload-lifecycle-e2e-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let bridge = CoreServicesRuntimeBridge::open_sqlite(
            database_path,
            HealthSnapshot {
                supervisor_generation: 4,
                desired_workloads: 0,
                workload_backend: "native_process_development".into(),
            },
        )
        .unwrap()
        .with_workload_lifecycle_provider_factory(manager);
        let server = spawn_signed_core_workload_get_server(
            pipe_name.clone(),
            authority,
            bridge,
            requests.len(),
        );
        let responses = requests
            .iter()
            .map(|(operation, payload)| {
                named_pipe_exchange(&pipe_name, *operation, payload.clone())
            })
            .collect();
        server.join().unwrap();
        responses
    }

    fn development_ping_launch() -> (NativeProcessLaunch, String) {
        let launch_root = workload_process::configured_test_launch_root();
        let image = std::env::var_os("OZMAOS_WINDOWS_TEST_PING_IMAGE")
            .map(PathBuf::from)
            .unwrap_or_else(|| launch_root.path().join("ping.exe"));
        if !image.exists() {
            let system_root = std::env::var_os("SystemRoot").expect("Windows SystemRoot");
            fs::copy(
                PathBuf::from(system_root).join("System32").join("ping.exe"),
                &image,
            )
            .expect("copy ping.exe into trusted test fixture root");
        }
        let digest = Sha256::digest(fs::read(&image).expect("read trusted ping fixture"));
        let digest = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        (
            NativeProcessLaunch {
                image,
                arguments: vec!["-n".into(), "30".into(), "127.0.0.1".into()],
                working_directory: None,
                resource_limits: WindowsJobResourceLimits::default(),
            },
            digest,
        )
    }

    fn authenticated_current_peer() -> WindowsPeerIdentity {
        let process = unsafe { GetCurrentProcess() };
        WindowsPeerIdentity {
            process_id: std::process::id(),
            process_created_filetime: process_creation_time(process).unwrap(),
            token_user_sid: process_user_sid(process).unwrap(),
            executable_path: process_image_path(process).unwrap(),
        }
    }

    fn make_symbolic_link(target: &Path, link: &Path, directory: bool) -> bool {
        let target: Vec<u16> = target.as_os_str().encode_wide().chain(Some(0)).collect();
        let link_path = link;
        let link: Vec<u16> = link_path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut flags = SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE;
        if directory {
            flags |= SYMBOLIC_LINK_FLAG_DIRECTORY;
        }
        if unsafe { CreateSymbolicLinkW(link.as_ptr(), target.as_ptr(), flags) } == 0 {
            eprintln!("symbolic links unavailable: Win32 error {}", unsafe {
                GetLastError()
            });
            return false;
        }
        let Ok(metadata) = fs::symlink_metadata(link_path) else {
            eprintln!("symbolic link API reported success but produced no reparse entry");
            return false;
        };
        if !metadata.file_type().is_symlink()
            && metadata.file_attributes()
                & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                == 0
        {
            eprintln!("symbolic link API created a non-reparse entry; reparse case skipped");
            let _ = fs::remove_file(link_path);
            let _ = fs::remove_dir(link_path);
            return false;
        }
        true
    }

    fn grant_group_write(path: &Path, group_sid_alias: &str) {
        let sddl: Vec<u16> =
            format!("D:P(A;OICI;FA;;;{group_sid_alias})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
                .encode_utf16()
                .chain(Some(0))
                .collect();
        let mut descriptor = null_mut();
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    null_mut(),
                )
            },
            0
        );
        let _descriptor = SecurityDescriptorAllocation(descriptor);
        let mut present = 0;
        let mut dacl = null_mut();
        let mut defaulted = 0;
        assert_ne!(
            unsafe {
                GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted)
            },
            0
        );
        assert_ne!(present, 0);
        assert!(!dacl.is_null());
        let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let status = unsafe {
            SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                windows_sys::Win32::Security::DACL_SECURITY_INFORMATION
                    | windows_sys::Win32::Security::PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        assert_eq!(status, 0, "SetNamedSecurityInfoW failed: {status}");
    }

    fn grant_creator_owner_inherit_only_write(path: &Path, allow_child_creation: bool) {
        let service_sid = process_user_sid(unsafe { GetCurrentProcess() }).unwrap();
        let mut service_sid_text = null_mut();
        assert_ne!(
            unsafe {
                ConvertSidToStringSidW(
                    service_sid.as_ptr().cast_mut().cast(),
                    &mut service_sid_text,
                )
            },
            0
        );
        let _service_sid_text = SecurityDescriptorAllocation(service_sid_text.cast());
        let service_sid_length = unsafe {
            (0..MAX_SID_BYTES)
                .position(|index| *service_sid_text.add(index) == 0)
                .expect("service SID text is NUL terminated")
        };
        let service_sid_text = String::from_utf16(unsafe {
            std::slice::from_raw_parts(service_sid_text, service_sid_length)
        })
        .unwrap();
        // Grant the test identity only FILE_ADD_FILE while materializing the
        // child. The final ACL removes that direct parent right, leaving only
        // the inherit-only CREATOR OWNER ACE on the parent.
        let child_create_ace = if allow_child_creation {
            format!("(A;;0x00000002;;;{service_sid_text})")
        } else {
            String::new()
        };
        let sddl =
            format!("D:P(A;OICIIO;FA;;;CO){child_create_ace}(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        let sddl: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut descriptor = null_mut();
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    null_mut(),
                )
            },
            0
        );
        let _descriptor = SecurityDescriptorAllocation(descriptor);
        let mut present = 0;
        let mut dacl = null_mut();
        let mut defaulted = 0;
        assert_ne!(
            unsafe {
                GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted)
            },
            0
        );
        assert_ne!(present, 0);
        assert!(!dacl.is_null());
        let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let status = unsafe {
            SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                windows_sys::Win32::Security::DACL_SECURITY_INFORMATION
                    | windows_sys::Win32::Security::PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        assert_eq!(status, 0, "SetNamedSecurityInfoW failed: {status}");
    }

    impl Drop for TestDatabase {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
            let mut wal = self.0.as_os_str().to_os_string();
            wal.push("-wal");
            let _ = fs::remove_file(wal);
            let mut shm = self.0.as_os_str().to_os_string();
            shm.push("-shm");
            let _ = fs::remove_file(shm);
            if let Some(parent) = self.0.parent() {
                let _ = fs::remove_dir_all(parent);
            }
        }
    }

    fn session(app_instance: &str, continuity: bool) -> AuthorizedWindowsSession {
        AuthorizedWindowsSession {
            context: AppSessionContext {
                app_instance: app_instance.into(),
                session: "session-sqlite-test".into(),
                owner: "owner-sqlite-test".into(),
                artifact_sha256: None,
                session_log_limits: None,
                settings: Some(SessionSettingsScope {
                    app_id: "org.ozma.sqlite-test".into(),
                    namespace: "org.ozma.sqlite-test.private".into(),
                    limits: ManifestSettingsLimits {
                        max_value_bytes: 64,
                        max_total_bytes: Some(256),
                    },
                    instance_continuity_authorized: continuity,
                }),
            },
            granted_capabilities: BTreeSet::from([PRIVATE_SETTINGS_CAPABILITY.into()]),
            allowed_operations: BTreeSet::from([5, 6]),
            allowed_workload_artifact_digests: BTreeSet::new(),
            validated_peer: None,
        }
    }

    fn request_id(byte: char) -> String {
        std::iter::repeat(byte).take(64).collect()
    }

    fn payload(value: &str, expected_revision: u64) -> Value {
        json!({
            "key":"theme",
            "value":value,
            "expected_revision":expected_revision
        })
    }

    struct PipeTestAuthority(AuthorizedWindowsSession);

    impl VerifiedCatalogSessionAuthority for PipeTestAuthority {
        fn authorize(
            &self,
            _peer: &WindowsPeerIdentity,
        ) -> Result<AuthorizedWindowsSession, AuthorityDenied> {
            Ok(self.0.clone())
        }
    }

    struct NotifyingPipeAuthority {
        session: AuthorizedWindowsSession,
        authorized: SyncSender<()>,
    }

    impl VerifiedCatalogSessionAuthority for NotifyingPipeAuthority {
        fn authorize(
            &self,
            _peer: &WindowsPeerIdentity,
        ) -> Result<AuthorizedWindowsSession, AuthorityDenied> {
            let _ = self.authorized.send(());
            Ok(self.session.clone())
        }
    }

    fn accept_test_pipe<A: VerifiedCatalogSessionAuthority>(
        name: &str,
        authority: &A,
        timeout: Duration,
    ) -> Result<AuthorizedPipeConnection, HostBoundaryError> {
        let sddl: Vec<u16> = "D:P(A;;GA;;;WD)".encode_utf16().chain(Some(0)).collect();
        let mut descriptor = null_mut();
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    null_mut(),
                )
            },
            0
        );
        let _descriptor = SecurityDescriptorAllocation(descriptor);
        let descriptor = unsafe { &mut *descriptor.cast::<SECURITY_DESCRIPTOR>() };
        let mut security = unsafe { ServicePipeSecurity::from_raw_descriptor(descriptor).unwrap() };
        create_and_accept_authorized_pipe_with_timeout(name, &mut security, authority, timeout)
    }

    fn open_test_pipe(name: &str) -> std::fs::File {
        let path = name.to_owned();
        let started = Instant::now();
        loop {
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
            {
                Ok(pipe) => return pipe,
                Err(error) if started.elapsed() < Duration::from_secs(5) => {
                    let _ = error;
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("could not connect test Named Pipe: {error}"),
            }
        }
    }

    #[derive(Default)]
    struct PipeCoreSpy(usize);

    impl CanonicalRuntimeBridge for PipeCoreSpy {
        type RuntimeContext = String;
        type BrokerRequest = (u32, Value);

        fn context_for(
            &mut self,
            session: &AuthorizedWindowsSession,
        ) -> Result<Self::RuntimeContext, PipeBrokerFault> {
            Ok(session.context.owner.clone())
        }

        fn request_for(
            &mut self,
            _context: &Self::RuntimeContext,
            _request_id: &str,
            operation: u32,
            payload: &Value,
            _deadline: Instant,
        ) -> Result<Self::BrokerRequest, PipeBrokerFault> {
            Ok((operation, payload.clone()))
        }

        fn dispatch(
            &mut self,
            context: &Self::RuntimeContext,
            request: &Self::BrokerRequest,
            _deadline: Instant,
        ) -> Result<Value, PipeBrokerFault> {
            self.0 += 1;
            Ok(json!({"owner":context,"operation":request.0,"payload":request.1}))
        }
    }

    fn pipe_request(operation: u32, payload: Value) -> Vec<u8> {
        let request_id = pipe_request_id(operation, &payload);
        let operation_name = match operation {
            1 => "health",
            2 => "workload_submit",
            3 => "workload_get",
            4 => "workload_stop",
            5 => "settings_get",
            6 => "settings_put",
            7 => "ozma_fs_get",
            8 => "ozma_fs_put",
            14 => "ozma_fs_committed_feed",
            35 => "ozma_fs_entry_lookup",
            36 => "ozma_fs_entry_feed",
            37 => "ozma_fs_entry_snapshot",
            _ => panic!("unexpected test operation"),
        };
        let body = serde_json::to_vec(&json!({
            "protocol_version": BROKER_PROTOCOL_VERSION,
            "request_id": request_id,
            "operation": operation_name,
            "payload": payload,
        }))
        .unwrap();
        let mut frame = Vec::with_capacity(body.len() + 4);
        frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
        frame.extend_from_slice(&body);
        frame
    }

    fn pipe_request_id(operation: u32, payload: &Value) -> String {
        let name = match operation {
            1 => "health",
            2 => "workload_submit",
            3 => "workload_get",
            4 => "workload_stop",
            5 => "settings_get",
            6 => "settings_put",
            7 => "ozma_fs_get",
            8 => "ozma_fs_put",
            14 => "ozma_fs_committed_feed",
            35 => "ozma_fs_entry_lookup",
            36 => "ozma_fs_entry_feed",
            37 => "ozma_fs_entry_snapshot",
            _ => panic!("unexpected test operation"),
        };
        hex_encode(&Sha256::digest(
            serde_json::to_vec(&(name, payload)).unwrap(),
        ))
    }

    #[test]
    fn named_pipe_rejects_nonzero_initial_length_byte_before_authority() {
        let mut authorized = session("app-instance-invalid-prefix", true);
        authorized.allowed_operations.insert(1);
        let (authorized_tx, authorized_rx) = mpsc::sync_channel(1);
        let authority = NotifyingPipeAuthority {
            session: authorized,
            authorized: authorized_tx,
        };
        let pipe_name = format!(
            r"\\.\pipe\ozmaos-invalid-prefix-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let name_for_server = pipe_name.clone();
        let server = thread::spawn(move || {
            accept_test_pipe(&name_for_server, &authority, Duration::from_secs(2))
                .err()
                .unwrap()
        });

        let mut pipe = open_test_pipe(&pipe_name);
        pipe.write_all(&[1]).unwrap();
        assert_eq!(
            server.join().unwrap(),
            HostBoundaryError::InvalidInitialFrameByte
        );
        assert!(authorized_rx.try_recv().is_err());
    }

    #[test]
    fn named_pipe_reads_only_one_length_byte_before_authority() {
        let mut authorized = session("app-instance-prefetched-prefix", true);
        authorized.allowed_operations.insert(1);
        let (authorized_tx, authorized_rx) = mpsc::sync_channel(1);
        let authority = NotifyingPipeAuthority {
            session: authorized,
            authorized: authorized_tx,
        };
        let pipe_name = format!(
            r"\\.\pipe\ozmaos-prefetched-prefix-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let name_for_server = pipe_name.clone();
        let server = thread::spawn(move || {
            let connection =
                accept_test_pipe(&name_for_server, &authority, Duration::from_secs(3)).unwrap();
            connection.serve_one_request_until(
                Instant::now() + Duration::from_secs(3),
                |_session, _request_id, operation, payload, _deadline| {
                    Ok(json!({"operation":operation,"payload":payload}))
                },
            )
        });

        let mut pipe = open_test_pipe(&pipe_name);
        let request = pipe_request(1, json!({"probe":"after-auth"}));
        assert_eq!(request[0], 0);
        pipe.write_all(&request[..1]).unwrap();
        authorized_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("authority must run after consuming only the initial length byte");
        // The remaining three length bytes and request body are withheld until
        // authority runs, then must still be available to the authorized reader.
        pipe.write_all(&request[1..]).unwrap();

        let mut prefix = [0_u8; 4];
        pipe.read_exact(&mut prefix).unwrap();
        let length = u32::from_be_bytes(prefix) as usize;
        let mut body = vec![0_u8; length];
        pipe.read_exact(&mut body).unwrap();
        let response: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(response["result"]["Ok"]["operation"], 1);
        assert_eq!(
            response["result"]["Ok"]["payload"],
            json!({"probe":"after-auth"})
        );
        drop(pipe);
        server.join().unwrap().unwrap();
    }

    #[test]
    fn named_pipe_initial_length_read_is_bounded_on_timeout_and_eof() {
        for close_client in [false, true] {
            let mut authorized = session("app-instance-prefix-close", true);
            authorized.allowed_operations.insert(1);
            let (authorized_tx, authorized_rx) = mpsc::sync_channel(1);
            let authority = NotifyingPipeAuthority {
                session: authorized,
                authorized: authorized_tx,
            };
            let pipe_name = format!(
                r"\\.\pipe\ozmaos-prefix-close-{}",
                NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
            );
            let name_for_server = pipe_name.clone();
            let server = thread::spawn(move || {
                accept_test_pipe(&name_for_server, &authority, Duration::from_millis(150))
                    .err()
                    .unwrap()
            });
            let mut pipe = open_test_pipe(&pipe_name);
            if close_client {
                drop(pipe);
                assert_eq!(server.join().unwrap(), HostBoundaryError::PipeConnectFailed);
            } else {
                assert_eq!(
                    server.join().unwrap(),
                    HostBoundaryError::PipeInitialFrameTimeout
                );
                let mut late_response = [0_u8; 4];
                assert!(
                    pipe.read_exact(&mut late_response).is_err(),
                    "data sent after the initial-frame deadline must not receive a late response"
                );
                drop(pipe);
            }
            assert!(authorized_rx.try_recv().is_err());
        }
    }

    #[test]
    fn overlapped_completion_during_timeout_drain_stays_past_deadline() {
        let drained_completion = Ok::<usize, PipeExchangeError>(1);
        assert_eq!(
            strict_deadline_after_drain(drained_completion),
            Err(PipeExchangeError::DeadlineExpired),
            "a completion observed only while draining after WAIT_TIMEOUT must not become success"
        );
    }

    fn named_pipe_exchange(name: &str, operation: u32, payload: Value) -> Value {
        let mut pipe = open_test_pipe(name);
        pipe.write_all(&pipe_request(operation, payload)).unwrap();
        let mut prefix = [0; 4];
        pipe.read_exact(&mut prefix).unwrap();
        let length = u32::from_be_bytes(prefix) as usize;
        assert!(length > 0 && length <= MAX_BROKER_FRAME_BYTES);
        let mut body = vec![0; length];
        let mut offset = 0;
        while offset < body.len() {
            match pipe.read(&mut body[offset..]) {
                Ok(0) => break,
                Ok(count) => offset += count,
                Err(error) if error.raw_os_error() == Some(233) => break,
                Err(error) => panic!("could not read Named Pipe response: {error}"),
            }
        }
        assert_eq!(offset, length, "response body was truncated by pipe close");
        serde_json::from_slice(&body).unwrap()
    }

    fn named_pipe_send_then_drop(name: &str, operation: u32, payload: Value) {
        let mut pipe = open_test_pipe(name);
        pipe.write_all(&pipe_request(operation, payload)).unwrap();
        drop(pipe);
    }

    fn serve_pipe_request<A: VerifiedCatalogSessionAuthority>(
        name: &str,
        authority: &A,
        security: &mut ServicePipeSecurity<'_>,
        bridge: &mut impl CanonicalRuntimeBridge,
    ) {
        let connection = create_and_accept_authorized_pipe_with_timeout(
            name,
            security,
            authority,
            Duration::from_secs(5),
        )
        .unwrap();
        connection
            .serve_one_request_with_bridge(Instant::now() + Duration::from_secs(5), bridge)
            .unwrap();
    }

    fn serve_pipe_request_with_ready<A: VerifiedCatalogSessionAuthority>(
        name: &str,
        authority: &A,
        security: &mut ServicePipeSecurity<'_>,
        bridge: &mut impl CanonicalRuntimeBridge,
        ready: &mpsc::Sender<()>,
    ) {
        let deadline = Instant::now() + Duration::from_secs(5);
        let connection = create_and_accept_authorized_pipe_with_deadlines_and_ready(
            name,
            security,
            authority,
            deadline,
            deadline,
            || {
                ready
                    .send(())
                    .expect("test client should wait for a created Named Pipe instance");
            },
        )
        .unwrap();
        connection
            .serve_one_request_with_bridge(Instant::now() + Duration::from_secs(5), bridge)
            .unwrap();
    }

    #[test]
    fn unavailable_authority_rejects_framed_file_entry_before_provider_dispatch() {
        let authority = UnavailableCatalogSessionAuthority;
        let peer = WindowsPeerIdentity {
            process_id: 1234,
            process_created_filetime: 5678,
            token_user_sid: vec![1, 2, 3],
            executable_path: OsString::from(r"C:\test\client.exe"),
        };
        assert_eq!(authority.authorize(&peer), Err(AuthorityDenied));

        let provider = seeded_file_entry_provider();
        let rows = || {
            let connection = provider.connection.lock().unwrap();
            ["revisions", "file_entries", "file_entry_changes"].map(|table| {
                connection
                    .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                        row.get::<_, u64>(0)
                    })
                    .unwrap()
            })
        };
        let before_rows = rows();
        let before_queries = provider.query_count();
        let pipe_name = format!(
            r"\\.\pipe\ozmaos-unavailable-authority-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let server_pipe_name = pipe_name.clone();
        let server = thread::spawn(move || {
            accept_test_pipe(
                &server_pipe_name,
                &UnavailableCatalogSessionAuthority,
                Duration::from_secs(5),
            )
            .map(|_| ())
        });

        let mut client = open_test_pipe(&pipe_name);
        client
            .write_all(&pipe_request(35, json!({"path":"/tree/alpha.png"})))
            .unwrap();
        let mut response_prefix = [0; 4];
        assert!(
            client.read_exact(&mut response_prefix).is_err(),
            "the fail-closed default authority must close the pipe without dispatching a response"
        );
        drop(client);

        assert_eq!(
            server.join().unwrap(),
            Err(HostBoundaryError::AuthorityRejected)
        );
        assert_eq!(provider.query_count(), before_queries);
        assert_eq!(rows(), before_rows);
    }

    #[test]
    fn named_pipe_authorized_session_dispatches_shared_core_settings_handler_to_sqlite() {
        let database = TestDatabase::new();
        let mut authorized = session("app-instance-pipe-e2e", true);
        authorized.allowed_operations.insert(1);
        let entry = current_process_catalog_entry(authorized);
        let (authority, _catalog_directory) = signed_test_catalog_authority(entry);
        let pipe_name = format!(
            r"\\.\pipe\ozmaos-settings-e2e-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let name_for_server = pipe_name.clone();
        let database_for_server = database.path().to_owned();
        let (pipe_ready_tx, pipe_ready_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let sddl: Vec<u16> = "D:P(A;;GA;;;WD)".encode_utf16().chain(Some(0)).collect();
            let mut descriptor = null_mut();
            assert_ne!(
                unsafe {
                    ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        sddl.as_ptr(),
                        SDDL_REVISION_1,
                        &mut descriptor,
                        null_mut(),
                    )
                },
                0
            );
            let _descriptor = SecurityDescriptorAllocation(descriptor);
            let descriptor = unsafe { &mut *descriptor.cast::<SECURITY_DESCRIPTOR>() };
            let mut security =
                unsafe { ServicePipeSecurity::from_raw_descriptor(descriptor).unwrap() };

            let health = HealthSnapshot {
                supervisor_generation: 4,
                desired_workloads: 0,
                workload_backend: "unconfigured".into(),
            };
            let mut bridge =
                CoreServicesRuntimeBridge::open_sqlite(&database_for_server, health.clone())
                    .unwrap();
            serve_pipe_request_with_ready(
                &name_for_server,
                &authority,
                &mut security,
                &mut bridge,
                &pipe_ready_tx,
            );
            serve_pipe_request_with_ready(
                &name_for_server,
                &authority,
                &mut security,
                &mut bridge,
                &pipe_ready_tx,
            );
            drop(bridge);

            let mut reopened =
                CoreServicesRuntimeBridge::open_sqlite(&database_for_server, health).unwrap();
            serve_pipe_request_with_ready(
                &name_for_server,
                &authority,
                &mut security,
                &mut reopened,
                &pipe_ready_tx,
            );
        });

        pipe_ready_rx
            .recv_timeout(Duration::from_secs(15))
            .expect("server must create the first Named Pipe instance before client connects");
        let put = named_pipe_exchange(
            &pipe_name,
            6,
            json!({"key":"theme","value":"dark","expected_revision":0}),
        );
        assert_eq!(
            put["result"]["Ok"],
            json!({
                "request_id":pipe_request_id(6, &json!({"key":"theme","value":"dark","expected_revision":0})),
                "revision":1
            })
        );
        pipe_ready_rx
            .recv_timeout(Duration::from_secs(15))
            .expect("server must create the second Named Pipe instance before client connects");
        let get = named_pipe_exchange(&pipe_name, 5, json!({"key":"theme"}));
        assert_eq!(get["result"]["Ok"], json!({"revision":1,"value":"dark"}));
        pipe_ready_rx
            .recv_timeout(Duration::from_secs(15))
            .expect("server must recreate the Named Pipe after provider reopen");
        let health = named_pipe_exchange(&pipe_name, 1, Value::Null);
        assert_eq!(health["result"]["Ok"]["status"], "ok");
        assert_eq!(health["result"]["Ok"]["supervisor_generation"], 4);
        assert_eq!(health["result"]["Ok"]["owner"], "owner-sqlite-test");
        assert_eq!(health["result"]["Ok"]["caller"], "app-instance-pipe-e2e");
        server.join().unwrap();
        let _ = fs::remove_file(database.path());
    }

    struct SlowCoreRuntimeBridge;

    impl CanonicalRuntimeBridge for SlowCoreRuntimeBridge {
        type RuntimeContext = ();
        type BrokerRequest = ();

        fn context_for(
            &mut self,
            _session: &AuthorizedWindowsSession,
        ) -> Result<Self::RuntimeContext, PipeBrokerFault> {
            Ok(())
        }

        fn request_for(
            &mut self,
            _context: &Self::RuntimeContext,
            _request_id: &str,
            _operation: u32,
            _payload: &Value,
            deadline: Instant,
        ) -> Result<Self::BrokerRequest, PipeBrokerFault> {
            if Instant::now() >= deadline {
                return Err(PipeBrokerFault::Unavailable);
            }
            Ok(())
        }

        fn dispatch(
            &mut self,
            _context: &Self::RuntimeContext,
            _request: &Self::BrokerRequest,
            deadline: Instant,
        ) -> Result<Value, PipeBrokerFault> {
            thread::sleep(Duration::from_millis(700));
            if Instant::now() >= deadline {
                return Err(PipeBrokerFault::Unavailable);
            }
            Ok(json!({"completed":true}))
        }
    }

    #[test]
    fn listener_accept_deadline_does_not_truncate_an_accepted_exchange() {
        let mut authorized = session("app-instance-slow-exchange", true);
        authorized.allowed_operations.insert(1);
        let entry = current_process_catalog_entry(authorized);
        let (authority, _catalog_directory) = signed_test_catalog_authority(entry);
        let pipe_name = format!(
            r"\\.\pipe\ozmaos-slow-exchange-e2e-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let server_pipe_name = pipe_name.clone();
        let server = thread::spawn(move || {
            let sddl: Vec<u16> = "D:P(A;;GA;;;WD)".encode_utf16().chain(Some(0)).collect();
            let mut descriptor = null_mut();
            assert_ne!(
                unsafe {
                    ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        sddl.as_ptr(),
                        SDDL_REVISION_1,
                        &mut descriptor,
                        null_mut(),
                    )
                },
                0
            );
            let _descriptor = SecurityDescriptorAllocation(descriptor);
            let descriptor = unsafe { &mut *descriptor.cast::<SECURITY_DESCRIPTOR>() };
            let mut security =
                unsafe { ServicePipeSecurity::from_raw_descriptor(descriptor).unwrap() };
            let mut bridge = SlowCoreRuntimeBridge;
            serve_core_runtime_listener_until_with_exchange_timeout_and_observer(
                &server_pipe_name,
                &mut security,
                &authority,
                Instant::now() + Duration::from_millis(500),
                Duration::from_secs(3),
                || false,
                &mut bridge,
                |_| {},
            )
            .unwrap()
        });

        let response = named_pipe_exchange(&pipe_name, 1, json!({"health":true}));
        assert_eq!(response["result"]["Ok"], json!({"completed":true}));
        assert_eq!(server.join().unwrap(), 1);
    }

    #[test]
    fn signed_named_pipe_file_entry_routes_use_session_owner_and_sqlite_pages() {
        let settings_database = TestDatabase::new();
        let provider = seeded_file_entry_provider();
        let query_counter = provider.clone();
        let mut authorized = session("app-instance-file-entry-pipe-e2e", true);
        authorized.allowed_operations = BTreeSet::from([35, 36, 37]);
        authorized
            .granted_capabilities
            .insert(OZMAFS_READ_CAPABILITY.to_owned());
        let entry = current_process_catalog_entry(authorized);
        let (authority, _catalog_directory) = signed_test_catalog_authority(entry);
        let pipe_name = format!(
            r"\\.\pipe\ozmaos-file-entry-read-e2e-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let bridge = CoreServicesRuntimeBridge::open_sqlite_with_file_entry_read_provider(
            settings_database.path(),
            HealthSnapshot {
                supervisor_generation: 4,
                desired_workloads: 0,
                workload_backend: "unconfigured".into(),
            },
            provider,
        )
        .unwrap();
        let server = spawn_signed_core_file_entry_server(pipe_name.clone(), authority, bridge, 5);

        let lookup = named_pipe_exchange(&pipe_name, 35, json!({"path":"/tree/alpha.png"}));
        assert_eq!(
            lookup["result"]["Ok"],
            json!({
                "entry_id":1,
                "path":"/tree/alpha.png",
                "item":"image",
                "item_revision":1
            })
        );
        let feed = named_pipe_exchange(&pipe_name, 36, json!({"cursor":null,"limit":1}));
        assert_eq!(feed["result"]["Ok"]["watermark"], 2);
        assert_eq!(
            feed["result"]["Ok"]["entries"][0]["path"],
            "/tree/alpha.png"
        );
        assert_eq!(
            feed["result"]["Ok"]["next"],
            json!({"owner":"owner-sqlite-test","watermark":2,"after_sequence":1})
        );

        let first = named_pipe_exchange(&pipe_name, 37, json!({"cursor":null,"limit":1}));
        assert_eq!(first["result"]["Ok"]["entry_sequence"], 2);
        assert_eq!(first["result"]["Ok"]["content_sequence"], 3);
        assert_eq!(
            first["result"]["Ok"]["entries"][0]["path"],
            "/tree/alpha.png"
        );
        let next = first["result"]["Ok"]["next"].clone();
        assert_eq!(
            next,
            json!({
                "owner":"owner-sqlite-test",
                "entry_sequence":2,
                "content_sequence":3,
                "after_path":"/tree/alpha.png"
            })
        );
        let second = named_pipe_exchange(&pipe_name, 37, json!({"cursor":next,"limit":1}));
        assert_eq!(
            second["result"]["Ok"]["entries"][0]["path"],
            "/tree/zeta.txt"
        );
        assert!(second["result"]["Ok"]["next"].is_null());

        let other_owner = named_pipe_exchange(&pipe_name, 35, json!({"path":"/tree/private.txt"}));
        assert_eq!(other_owner["result"]["Err"], "not_found");
        assert_eq!(server.join().unwrap(), ());
        assert_eq!(query_counter.query_count(), 5);
    }

    #[test]
    fn signed_named_pipe_file_entry_snapshot_resumes_after_sqlite_reopen() {
        let settings_database = TestDatabase::new();
        let directory = TestDirectory::new();
        let ozmafs_database = directory.path().join("snapshot-route.sqlite");
        let mut provider = SqliteFileEntryReadProvider::open(&ozmafs_database).unwrap();
        for (path, item) in [("/tree/a", "a"), ("/tree/b", "b"), ("/tree/c", "c")] {
            provider
                .seed_file_entry("owner-sqlite-test", path, item, item.as_bytes())
                .unwrap();
        }
        provider
            .seed_file_entry("owner-other", "/private/a", "private-a", b"private-a")
            .unwrap();
        provider
            .seed_file_entry("owner-other", "/private/b", "private-b", b"private-b")
            .unwrap();

        let mut other_owner = session("app-instance-file-entry-snapshot-other-owner", false);
        other_owner.context.owner = "owner-other".into();
        other_owner.allowed_operations = BTreeSet::from([37]);
        other_owner
            .granted_capabilities
            .insert(OZMAFS_READ_CAPABILITY.to_owned());
        let entry = current_process_catalog_entry(other_owner);
        let (authority, _catalog_directory) = signed_test_catalog_authority(entry);
        let other_owner_pipe = format!(
            r"\\.\pipe\ozmaos-file-entry-snapshot-other-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let bridge = CoreServicesRuntimeBridge::open_sqlite_with_file_entry_read_provider(
            settings_database.path(),
            HealthSnapshot {
                supervisor_generation: 3,
                desired_workloads: 0,
                workload_backend: "unconfigured".into(),
            },
            provider.clone(),
        )
        .unwrap();
        let server =
            spawn_signed_core_file_entry_server(other_owner_pipe.clone(), authority, bridge, 1);
        let other_owner_first =
            named_pipe_exchange(&other_owner_pipe, 37, json!({"cursor":null,"limit":1}));
        assert_eq!(
            other_owner_first["result"]["Ok"]["entries"][0]["path"],
            "/private/a"
        );
        let other_owner_cursor = other_owner_first["result"]["Ok"]["next"].clone();
        server.join().unwrap();

        let mut authorized = session("app-instance-file-entry-snapshot-reopen", false);
        authorized.allowed_operations = BTreeSet::from([37]);
        authorized
            .granted_capabilities
            .insert(OZMAFS_READ_CAPABILITY.to_owned());
        let entry = current_process_catalog_entry(authorized);
        let (authority, _catalog_directory) = signed_test_catalog_authority(entry);
        let first_pipe = format!(
            r"\\.\pipe\ozmaos-file-entry-snapshot-first-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let bridge = CoreServicesRuntimeBridge::open_sqlite_with_file_entry_read_provider(
            settings_database.path(),
            HealthSnapshot {
                supervisor_generation: 4,
                desired_workloads: 0,
                workload_backend: "unconfigured".into(),
            },
            provider.clone(),
        )
        .unwrap();
        let server = spawn_signed_core_file_entry_server(first_pipe.clone(), authority, bridge, 1);
        let first = named_pipe_exchange(&first_pipe, 37, json!({"cursor":null,"limit":1}));
        assert_eq!(first["result"]["Ok"]["entries"][0]["path"], "/tree/a");
        let resume = first["result"]["Ok"]["next"].clone();
        server.join().unwrap();
        drop(provider);

        let mut reopened = SqliteFileEntryReadProvider::open(&ozmafs_database).unwrap();
        let mut authorized = session("app-instance-file-entry-snapshot-reopen", false);
        authorized.allowed_operations = BTreeSet::from([37]);
        authorized
            .granted_capabilities
            .insert(OZMAFS_READ_CAPABILITY.to_owned());
        let entry = current_process_catalog_entry(authorized);
        let (authority, _catalog_directory) = signed_test_catalog_authority(entry);
        let second_pipe = format!(
            r"\\.\pipe\ozmaos-file-entry-snapshot-second-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let bridge = CoreServicesRuntimeBridge::open_sqlite_with_file_entry_read_provider(
            settings_database.path(),
            HealthSnapshot {
                supervisor_generation: 5,
                desired_workloads: 0,
                workload_backend: "unconfigured".into(),
            },
            reopened.clone(),
        )
        .unwrap();
        let server = spawn_signed_core_file_entry_server(second_pipe.clone(), authority, bridge, 4);
        let second = named_pipe_exchange(&second_pipe, 37, json!({"cursor":resume,"limit":1}));
        assert_eq!(second["result"]["Ok"]["entries"][0]["path"], "/tree/b");
        let stale = second["result"]["Ok"]["next"].clone();
        let third = named_pipe_exchange(&second_pipe, 37, json!({"cursor":stale,"limit":1}));
        assert_eq!(third["result"]["Ok"]["entries"][0]["path"], "/tree/c");
        assert!(third["result"]["Ok"]["next"].is_null());

        reopened
            .seed_file_entry("owner-sqlite-test", "/tree/d", "d", b"d")
            .unwrap();
        let before = reopened
            .connection
            .lock()
            .unwrap()
            .query_row("SELECT count(*) FROM file_entry_changes", [], |row| {
                row.get::<_, u64>(0)
            })
            .unwrap();
        let stale_denied = named_pipe_exchange(&second_pipe, 37, json!({"cursor":stale,"limit":1}));
        assert_eq!(stale_denied["result"]["Err"], "invalid_request");
        let foreign_denied = named_pipe_exchange(
            &second_pipe,
            37,
            json!({"cursor":other_owner_cursor,"limit":1}),
        );
        assert_eq!(foreign_denied["result"]["Err"], "invalid_request");
        assert_eq!(server.join().unwrap(), ());
        let after = reopened
            .connection
            .lock()
            .unwrap()
            .query_row("SELECT count(*) FROM file_entry_changes", [], |row| {
                row.get::<_, u64>(0)
            })
            .unwrap();
        assert_eq!(after, before);
    }

    #[test]
    fn signed_named_pipe_cursor_is_denied_after_read_grant_revocation_and_reopen() {
        let settings_database = TestDatabase::new();
        let ozmafs_directory = TestDirectory::new();
        let ozmafs_database = ozmafs_directory.path().join("ozmafs.sqlite");
        let mut provider = SqliteFileEntryReadProvider::open(&ozmafs_database).unwrap();
        provider
            .seed_file_entry("owner-sqlite-test", "/tree/alpha.png", "image", b"a1")
            .unwrap();
        provider
            .seed_file_entry("owner-sqlite-test", "/tree/zeta.txt", "doc", b"z1")
            .unwrap();

        // The first service instance issues a durable snapshot cursor while
        // this exact app instance and owner have the file-read grant.
        let mut granted = session("app-instance-file-entry-revocation", false);
        granted.allowed_operations = BTreeSet::from([35, 36, 37]);
        granted
            .granted_capabilities
            .insert(OZMAFS_READ_CAPABILITY.to_owned());
        let granted_entry = current_process_catalog_entry(granted.clone());
        let (granted_authority, _granted_catalog) = signed_test_catalog_authority(granted_entry);
        let first_pipe = format!(
            r"\\.\pipe\ozmaos-file-entry-revocation-first-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let first_bridge = CoreServicesRuntimeBridge::open_sqlite_with_file_entry_read_provider(
            settings_database.path(),
            HealthSnapshot {
                supervisor_generation: 4,
                desired_workloads: 0,
                workload_backend: "unconfigured".into(),
            },
            provider.clone(),
        )
        .unwrap();
        let first_server = spawn_signed_core_file_entry_server(
            first_pipe.clone(),
            granted_authority,
            first_bridge,
            1,
        );
        let first_page = named_pipe_exchange(&first_pipe, 37, json!({"cursor":null,"limit":1}));
        assert_eq!(
            first_page["result"]["Ok"]["entries"][0]["path"],
            "/tree/alpha.png"
        );
        let cursor = first_page["result"]["Ok"]["next"].clone();
        assert_eq!(cursor["owner"], "owner-sqlite-test");
        first_server.join().unwrap();
        assert_eq!(provider.query_count(), 1);

        let row_counts = || {
            let connection = provider.connection.lock().unwrap();
            (
                connection
                    .query_row("SELECT count(*) FROM revisions", [], |row| {
                        row.get::<_, u64>(0)
                    })
                    .unwrap(),
                connection
                    .query_row("SELECT count(*) FROM file_entries", [], |row| {
                        row.get::<_, u64>(0)
                    })
                    .unwrap(),
                connection
                    .query_row("SELECT count(*) FROM file_entry_changes", [], |row| {
                        row.get::<_, u64>(0)
                    })
                    .unwrap(),
            )
        };
        let before_reopen = row_counts();
        assert_eq!(before_reopen, (2, 2, 2));
        drop(provider);

        // Reopen the same durable OzmaFS database for the same app identity,
        // but construct a newly signed catalog entry with its read grant gone.
        granted.granted_capabilities.remove(OZMAFS_READ_CAPABILITY);
        let revoked_entry = current_process_catalog_entry(granted);
        let (revoked_authority, _revoked_catalog) = signed_test_catalog_authority(revoked_entry);
        let reopened_provider = SqliteFileEntryReadProvider::open(&ozmafs_database).unwrap();
        let bridge = CoreServicesRuntimeBridge::open_sqlite_with_file_entry_read_provider(
            settings_database.path(),
            HealthSnapshot {
                supervisor_generation: 5,
                desired_workloads: 0,
                workload_backend: "unconfigured".into(),
            },
            reopened_provider.clone(),
        )
        .unwrap();
        let revoked_pipe = format!(
            r"\\.\pipe\ozmaos-file-entry-revocation-second-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let revoked_server =
            spawn_signed_core_file_entry_server(revoked_pipe.clone(), revoked_authority, bridge, 1);
        let denied = named_pipe_exchange(&revoked_pipe, 37, json!({"cursor":cursor,"limit":1}));
        assert_eq!(denied["result"]["Err"], "denied");
        revoked_server.join().unwrap();

        assert_eq!(reopened_provider.query_count(), 0);
        let connection = reopened_provider.connection.lock().unwrap();
        let after_reopen = (
            connection
                .query_row("SELECT count(*) FROM revisions", [], |row| {
                    row.get::<_, u64>(0)
                })
                .unwrap(),
            connection
                .query_row("SELECT count(*) FROM file_entries", [], |row| {
                    row.get::<_, u64>(0)
                })
                .unwrap(),
            connection
                .query_row("SELECT count(*) FROM file_entry_changes", [], |row| {
                    row.get::<_, u64>(0)
                })
                .unwrap(),
        );
        assert_eq!(after_reopen, before_reopen);
    }

    #[test]
    fn signed_named_pipe_file_entry_denials_precede_provider_effects() {
        let settings_database = TestDatabase::new();
        let provider = seeded_file_entry_provider();
        let base_session = || {
            let mut authorized = session("app-instance-file-entry-denial", false);
            authorized.allowed_operations = BTreeSet::from([35, 36, 37]);
            authorized
                .granted_capabilities
                .insert(OZMAFS_READ_CAPABILITY.to_owned());
            authorized
        };

        let mut missing_operation = base_session();
        missing_operation.allowed_operations = BTreeSet::from([35]);
        let denied = signed_file_entry_exchange(
            settings_database.path(),
            provider.clone(),
            missing_operation,
            37,
            json!({"cursor":null,"limit":1}),
        );
        assert_eq!(denied["result"]["Err"], "denied");
        assert_eq!(provider.query_count(), 0);

        let mut missing_capability = base_session();
        missing_capability
            .granted_capabilities
            .remove(OZMAFS_READ_CAPABILITY);
        let denied = signed_file_entry_exchange(
            settings_database.path(),
            provider.clone(),
            missing_capability,
            37,
            json!({"cursor":null,"limit":1}),
        );
        assert_eq!(denied["result"]["Err"], "denied");
        assert_eq!(provider.query_count(), 0);

        let foreign_cursor = signed_file_entry_exchange(
            settings_database.path(),
            provider.clone(),
            base_session(),
            37,
            json!({
                "cursor":{
                    "owner":"owner-other-test",
                    "entry_sequence":1,
                    "content_sequence":1,
                    "after_path":"/tree/private.txt"
                },
                "limit":1
            }),
        );
        assert_eq!(foreign_cursor["result"]["Err"], "invalid_request");
        assert_eq!(provider.query_count(), 0);

        for limit in [0, MAX_FILE_ENTRY_PAGE + 1] {
            let invalid_limit = signed_file_entry_exchange(
                settings_database.path(),
                provider.clone(),
                base_session(),
                37,
                json!({"cursor":null,"limit":limit}),
            );
            assert_eq!(invalid_limit["result"]["Err"], "invalid_request");
            assert_eq!(provider.query_count(), 0);
        }

        let before = provider.connection.lock().unwrap().total_changes();
        let stale_cursor = signed_file_entry_exchange(
            settings_database.path(),
            provider.clone(),
            base_session(),
            37,
            json!({
                "cursor":{
                    "owner":"owner-sqlite-test",
                    "entry_sequence":1,
                    "content_sequence":2,
                    "after_path":"/tree/alpha.png"
                },
                "limit":1
            }),
        );
        assert_eq!(stale_cursor["result"]["Err"], "invalid_request");
        assert_eq!(provider.query_count(), 1);
        assert_eq!(
            provider.connection.lock().unwrap().total_changes(),
            before,
            "stale-cursor validation must not mutate the development database"
        );
    }

    #[test]
    fn signed_named_pipe_workload_get_returns_only_authenticated_self_observation() {
        let database = TestDatabase::new();
        let authorized = workload_get_session();
        let factory =
            DevelopmentWindowsSelfWorkloadGetProviderFactory::new(authorized.context.clone())
                .unwrap();
        let query_counter = factory.clone();
        let response = signed_workload_get_exchange(
            database.path(),
            factory,
            authorized,
            3,
            json!({"workload_id":"dashboard-self"}),
        );

        assert_eq!(
            response["result"]["Ok"],
            json!({
                "store_revision":1,
                "desired":{
                    "id":"dashboard-self",
                    "revision":1,
                    "backend":"native_process",
                    "phase":"running",
                    "artifact_digest":"a".repeat(64),
                    "requirements":{"version":1,"require_hard":[]},
                    "admission_reservation_id":null
                },
                "observed":{"phase":"running","applied_revision":1,"failure":null}
            })
        );
        let encoded = response["result"]["Ok"].to_string();
        for forbidden in ["pid", "path", "command"] {
            assert!(!encoded.contains(forbidden));
        }
        assert_eq!(query_counter.provider_calls(), 1);
        assert_eq!(query_counter.factory_calls(), 1);
    }

    #[cfg(feature = "scm-test-failpoints")]
    #[test]
    fn scm_dashboard_self_workload_get_derives_identity_from_authorized_session() {
        let database = TestDatabase::new();
        let mut authorized = workload_get_session();
        authorized.context.settings = Some(SessionSettingsScope {
            app_id: "org.ozma.core-dashboard-cli".into(),
            namespace: "org.ozma.core-dashboard-cli.private".into(),
            limits: ManifestSettingsLimits {
                max_value_bytes: 4096,
                max_total_bytes: None,
            },
            instance_continuity_authorized: true,
        });
        authorized.context.validate_contract().unwrap();
        let factory = DevelopmentWindowsSelfWorkloadGetProviderFactory::for_scm_dashboard_session();
        let response = signed_workload_get_exchange(
            database.path(),
            factory,
            authorized,
            3,
            json!({"workload_id":"dashboard-self"}),
        );
        let observed = &response["result"]["Ok"];
        assert_eq!(observed["desired"]["id"], "dashboard-self");
        assert_eq!(observed["desired"]["phase"], "running");
        assert_eq!(observed["observed"]["phase"], "running");
        assert_eq!(observed["desired"]["artifact_digest"], "a".repeat(64));
        let encoded = observed.to_string();
        for forbidden in ["pid", "path", "command"] {
            assert!(!encoded.contains(forbidden));
        }
    }

    #[test]
    fn signed_named_pipe_workload_get_masks_foreign_and_unknown_ids() {
        let database = TestDatabase::new();
        let authorized = workload_get_session();
        let factory =
            DevelopmentWindowsSelfWorkloadGetProviderFactory::new(authorized.context.clone())
                .unwrap();
        let query_counter = factory.clone();

        let unknown = signed_workload_get_exchange(
            database.path(),
            factory.clone(),
            authorized.clone(),
            3,
            json!({"workload_id":"unknown"}),
        );
        assert_eq!(unknown["result"]["Err"], "not_found");

        let mut foreign_session = authorized.clone();
        foreign_session.context.owner = "another-owner".into();
        foreign_session.context.app_instance = "another-instance".into();
        foreign_session.context.session = "another-session".into();
        let foreign = signed_workload_get_exchange(
            database.path(),
            factory,
            foreign_session,
            3,
            json!({"workload_id":"dashboard-self"}),
        );
        assert_eq!(foreign["result"]["Err"], "not_found");
        assert_eq!(query_counter.provider_calls(), 2);
        assert_eq!(query_counter.factory_calls(), 2);
    }

    #[test]
    fn signed_named_pipe_workload_get_denials_precede_provider_effects() {
        let database = TestDatabase::new();
        let base = workload_get_session();
        let factory =
            DevelopmentWindowsSelfWorkloadGetProviderFactory::new(base.context.clone()).unwrap();
        let query_counter = factory.clone();

        let mut missing_operation = base.clone();
        missing_operation.allowed_operations = BTreeSet::from([1]);
        let denied = signed_workload_get_exchange(
            database.path(),
            factory.clone(),
            missing_operation,
            3,
            json!({"workload_id":"dashboard-self"}),
        );
        assert_eq!(denied["result"]["Err"], "denied");
        assert_eq!(query_counter.provider_calls(), 0);
        assert_eq!(query_counter.factory_calls(), 0);

        let mut missing_capability = base.clone();
        missing_capability.granted_capabilities.clear();
        let denied = signed_workload_get_exchange(
            database.path(),
            factory.clone(),
            missing_capability,
            3,
            json!({"workload_id":"dashboard-self"}),
        );
        assert_eq!(denied["result"]["Err"], "denied");
        assert_eq!(query_counter.provider_calls(), 0);
        assert_eq!(query_counter.factory_calls(), 0);

        let caller_process_selection = signed_workload_get_exchange(
            database.path(),
            factory,
            base,
            3,
            json!({"workload_id":"dashboard-self","pid":1234,"path":"C:\\\\app.exe","command":"app"}),
        );
        assert_eq!(caller_process_selection["result"]["Err"], "invalid_request");
        assert_eq!(query_counter.provider_calls(), 0);
        assert_eq!(query_counter.factory_calls(), 0);
    }

    #[test]
    fn windows_core_sqlite_composition_opens_both_stores_and_requires_launch_root() {
        let settings = TestDatabase::new();
        let ozmafs = TestDatabase::new();
        let workload = TestDatabase::new();
        let health = HealthSnapshot {
            supervisor_generation: 1,
            desired_workloads: 0,
            workload_backend: "native_process_development".into(),
        };

        assert!(matches!(
            CoreServicesRuntimeBridge::open_sqlite_with_native_workloads(
                settings.path(),
                workload.path(),
                health.clone(),
                NativeProcessLaunchRegistry::new([]),
            ),
            Err(CoreServicesOpenError::MissingTrustedLaunchRoot)
        ));

        let registry = NativeProcessLaunchRegistry::with_trusted_root(
            workload_process::configured_test_launch_root(),
            [],
        );
        assert!(matches!(
            CoreServicesRuntimeBridge::open_sqlite_with_native_workloads(
                settings.path(),
                settings.path(),
                health.clone(),
                registry.clone(),
            ),
            Err(CoreServicesOpenError::SharedSettingsAndWorkloadDatabase)
        ));

        assert!(matches!(
            CoreServicesRuntimeBridge::open_sqlite_with_native_workloads_and_ozmafs(
                settings.path(),
                settings.path(),
                workload.path(),
                health.clone(),
                registry.clone(),
            ),
            Err(CoreServicesOpenError::SharedSettingsAndOzmaFsDatabase)
        ));
        assert!(matches!(
            CoreServicesRuntimeBridge::open_sqlite_with_native_workloads_and_ozmafs(
                settings.path(),
                ozmafs.path(),
                ozmafs.path(),
                health.clone(),
                registry.clone(),
            ),
            Err(CoreServicesOpenError::SharedWorkloadAndOzmaFsDatabase)
        ));
        assert!(matches!(
            CoreServicesRuntimeBridge::open_sqlite_with_native_workloads_and_ozmafs(
                settings.path(),
                ozmafs.path(),
                settings.path(),
                health.clone(),
                registry.clone(),
            ),
            Err(CoreServicesOpenError::SharedSettingsAndWorkloadDatabase)
        ));

        let bridge = CoreServicesRuntimeBridge::open_sqlite_with_native_workloads(
            settings.path(),
            workload.path(),
            health.clone(),
            registry.clone(),
        )
        .expect("open the settings and workload stores as one Core composition");
        drop(bridge);

        let bridge = CoreServicesRuntimeBridge::open_sqlite_with_native_workloads_and_ozmafs(
            settings.path(),
            ozmafs.path(),
            workload.path(),
            health,
            registry.clone(),
        )
        .expect("open the three stores at distinct host-selected database paths");
        assert!(matches!(
            CoreServicesRuntimeBridge::open_sqlite_with_native_workloads_and_ozmafs(
                settings.path(),
                ozmafs.path(),
                workload.path(),
                HealthSnapshot {
                    supervisor_generation: 1,
                    desired_workloads: 0,
                    workload_backend: "native_process_development".into(),
                },
                registry.clone(),
            ),
            Err(CoreServicesOpenError::StateRootLocked)
        ));
        drop(bridge);
        let reopened = CoreServicesRuntimeBridge::open_sqlite_with_native_workloads_and_ozmafs(
            settings.path(),
            ozmafs.path(),
            workload.path(),
            HealthSnapshot {
                supervisor_generation: 1,
                desired_workloads: 0,
                workload_backend: "native_process_development".into(),
            },
            registry,
        )
        .expect("state-root lock is released when the composition drops");
        drop(reopened);
    }

    #[test]
    fn combined_sqlite_composition_replays_settings_and_ozmafs_after_reopen() {
        let settings = TestDatabase::new();
        let ozmafs = TestDatabase::new();
        let workload = TestDatabase::new();
        let health = HealthSnapshot {
            supervisor_generation: 1,
            desired_workloads: 0,
            workload_backend: "native_process_development".into(),
        };
        let registry = NativeProcessLaunchRegistry::with_trusted_root(
            workload_process::configured_test_launch_root(),
            [],
        );
        let mut authorized = session("app-instance-composed-recovery", true);
        authorized.allowed_operations = BTreeSet::from([5, 6, 7, 8]);
        authorized.granted_capabilities.extend([
            ozmaos_core_runtime_services::item_store::ITEM_GET_CAPABILITY.to_owned(),
            ozmaos_core_runtime_services::item_store::ITEM_PUT_CAPABILITY.to_owned(),
        ]);

        let settings_payload = json!({
            "key":"theme",
            "value":{"mode":"dark"},
            "expected_revision":0
        });
        let item_payload = json!({
            "item":"notes-today",
            "bytes":[111,107],
            "expected_revision":0
        });
        let settings_request_id = pipe_request_id(6, &settings_payload);
        let item_request_id = pipe_request_id(8, &item_payload);
        let settings_receipt;
        let item_receipt;
        {
            let mut bridge =
                CoreServicesRuntimeBridge::open_sqlite_with_native_workloads_and_ozmafs(
                    settings.path(),
                    ozmafs.path(),
                    workload.path(),
                    health.clone(),
                    registry.clone(),
                )
                .unwrap();
            let runtime_context = bridge.context_for(&authorized).unwrap();
            let request_deadline = Instant::now() + Duration::from_secs(5);
            let broker_request = bridge
                .request_for(
                    &runtime_context,
                    &settings_request_id,
                    6,
                    &settings_payload,
                    request_deadline,
                )
                .unwrap();
            settings_receipt = bridge
                .dispatch(&runtime_context, &broker_request, request_deadline)
                .unwrap_or_else(|error| panic!("settings put failed: {error:?}"));
            item_receipt = dispatch_core_runtime_bridge(
                &mut bridge,
                &authorized,
                &item_request_id,
                8,
                &item_payload,
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap();
            assert_eq!(
                settings_receipt,
                json!({"request_id":settings_request_id,"revision":1})
            );
            assert_eq!(
                item_receipt,
                json!({"request_id":item_request_id,"revision":1,"outcome":"committed"})
            );
        }

        // Reopening all three stores models a service process restart. Exact
        // retries must return their original receipts, and reads must observe
        // the committed values without creating another revision.
        let mut reopened = CoreServicesRuntimeBridge::open_sqlite_with_native_workloads_and_ozmafs(
            settings.path(),
            ozmafs.path(),
            workload.path(),
            health,
            registry,
        )
        .unwrap();
        assert_eq!(
            dispatch_core_runtime_bridge(
                &mut reopened,
                &authorized,
                &settings_request_id,
                6,
                &settings_payload,
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap(),
            settings_receipt
        );
        assert_eq!(
            dispatch_core_runtime_bridge(
                &mut reopened,
                &authorized,
                "settings-read-1",
                5,
                &json!({"key":"theme"}),
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap(),
            json!({"revision":1,"value":{"mode":"dark"}})
        );
        assert_eq!(
            dispatch_core_runtime_bridge(
                &mut reopened,
                &authorized,
                &item_request_id,
                8,
                &item_payload,
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap(),
            item_receipt
        );
        assert_eq!(
            dispatch_core_runtime_bridge(
                &mut reopened,
                &authorized,
                "item-read-1",
                7,
                &json!({"item":"notes-today","revision":null}),
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap(),
            json!({"revision":1,"digest":format!("{:x}", Sha256::digest(b"ok")),"bytes":[111, 107]})
        );
    }

    #[test]
    fn signed_named_pipe_workload_submit_get_stop_uses_host_owned_launch_record() {
        let database = TestDatabase::new();
        let (launch, digest) = development_ping_launch();
        let registry = NativeProcessLaunchRegistry::with_trusted_root(
            workload_process::configured_test_launch_root(),
            [(digest.clone(), launch)],
        );
        let mut manager = WindowsWorkloadProcessManager::new(registry);
        let authorized = workload_lifecycle_session()
            .with_allowed_workload_artifact_digests([digest.clone()])
            .unwrap();
        let responses = signed_workload_lifecycle_exchange(
            database.path(),
            manager.clone(),
            authorized.clone(),
            &[
                (
                    2,
                    json!({
                        "workload_id":"workload-pipe-e2e",
                        "expected_store_revision":0,
                        "backend":"native_process",
                        "artifact_digest":digest
                    }),
                ),
                (3, json!({"workload_id":"workload-pipe-e2e"})),
                (
                    4,
                    json!({
                        "workload_id":"workload-pipe-e2e",
                        "expected_workload_revision":1
                    }),
                ),
            ],
        );

        assert_eq!(responses.len(), 3);
        assert_eq!(
            responses[0]["result"]["Ok"],
            json!({
                "disposition":"desired_committed",
                "execution":"pending",
                "store_revision":1,
                "workload_revision":1,
                "replayed":false
            }),
            "unexpected workload Submit response: {responses:?}"
        );
        assert_eq!(
            responses[1]["result"]["Ok"]["desired"]["artifact_digest"],
            json!(digest)
        );
        assert_eq!(responses[1]["result"]["Ok"]["observed"]["phase"], "running");
        assert_eq!(responses[2]["result"]["Ok"]["workload_revision"], 2);
        assert_eq!(
            manager
                .get(&authorized.context, "workload-pipe-e2e")
                .unwrap()
                .observed
                .phase,
            WorkloadObservedPhase::Stopped
        );
    }

    #[derive(Default)]
    struct PipeWorkloadSubmitGate {
        entered: Mutex<bool>,
        released: Mutex<bool>,
        changed: std::sync::Condvar,
    }

    impl PipeWorkloadSubmitGate {
        fn block_submit(&self) {
            let mut entered = self.entered.lock().unwrap();
            *entered = true;
            self.changed.notify_all();
            drop(entered);
            let mut released = self.released.lock().unwrap();
            while !*released {
                released = self.changed.wait(released).unwrap();
            }
        }

        fn wait_until_entered(&self, timeout: Duration) -> bool {
            let deadline = Instant::now() + timeout;
            let mut entered = self.entered.lock().unwrap();
            while !*entered {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return false;
                }
                let (next, result) = self.changed.wait_timeout(entered, remaining).unwrap();
                entered = next;
                if result.timed_out() && !*entered {
                    return false;
                }
            }
            true
        }

        fn release(&self) {
            *self.released.lock().unwrap() = true;
            self.changed.notify_all();
        }
    }

    #[derive(Clone)]
    struct GatedPipeWorkloadFactory(Arc<PipeWorkloadSubmitGate>);

    impl WindowsWorkloadLifecycleProviderFactory for GatedPipeWorkloadFactory {
        fn clone_box(&self) -> Box<dyn WindowsWorkloadLifecycleProviderFactory> {
            Box::new(self.clone())
        }

        fn get_provider_for_authorized_session(
            &self,
            _session: &AuthorizedWindowsSession,
        ) -> Box<dyn WorkloadGetProvider> {
            Box::new(GatedPipeWorkloadGetProvider)
        }

        fn submit_provider_for_authorized_session(
            &self,
            _session: &AuthorizedWindowsSession,
        ) -> Box<dyn WorkloadSubmitProvider> {
            Box::new(GatedPipeWorkloadSubmitProvider(self.0.clone()))
        }

        fn stop_provider_for_authorized_session(
            &self,
            _session: &AuthorizedWindowsSession,
        ) -> Box<dyn WorkloadStopProvider> {
            Box::new(GatedPipeWorkloadStopProvider)
        }
    }

    struct GatedPipeWorkloadGetProvider;

    impl WorkloadGetProvider for GatedPipeWorkloadGetProvider {
        fn get(
            &mut self,
            _session: &AppSessionContext,
            workload_id: &str,
        ) -> Result<WorkloadGetResponse, PipeBrokerFault> {
            Ok(WorkloadGetResponse {
                store_revision: 1,
                desired: WorkloadGetDesired {
                    id: workload_id.to_owned(),
                    revision: 1,
                    backend: WorkloadBackend::NativeProcess,
                    phase: WorkloadDesiredPhase::Running,
                    artifact_digest: "a".repeat(64),
                    requirements: WorkloadRequirements::default(),
                    admission_reservation_id: None,
                },
                observed: WorkloadGetObserved {
                    phase: WorkloadObservedPhase::Running,
                    applied_revision: Some(1),
                    failure: None,
                },
            })
        }
    }

    struct GatedPipeWorkloadSubmitProvider(Arc<PipeWorkloadSubmitGate>);

    impl WorkloadSubmitProvider for GatedPipeWorkloadSubmitProvider {
        fn submit(
            &mut self,
            _session: &AppSessionContext,
            _request_id: &str,
            _request: &WorkloadSubmitRequest,
        ) -> Result<WorkloadMutationResponse, PipeBrokerFault> {
            self.0.block_submit();
            Ok(WorkloadMutationResponse {
                disposition:
                    ozmaos_core_runtime_services::WorkloadMutationDisposition::DesiredCommitted,
                execution: ozmaos_core_runtime_services::WorkloadMutationExecution::Pending,
                store_revision: 1,
                workload_revision: 1,
                replayed: false,
            })
        }
    }

    struct GatedPipeWorkloadStopProvider;

    impl WorkloadStopProvider for GatedPipeWorkloadStopProvider {
        fn stop(
            &mut self,
            _session: &AppSessionContext,
            _request_id: &str,
            _request: &WorkloadStopRequest,
        ) -> Result<WorkloadMutationResponse, PipeBrokerFault> {
            Ok(WorkloadMutationResponse {
                disposition:
                    ozmaos_core_runtime_services::WorkloadMutationDisposition::DesiredCommitted,
                execution: ozmaos_core_runtime_services::WorkloadMutationExecution::Pending,
                store_revision: 2,
                workload_revision: 2,
                replayed: false,
            })
        }
    }

    #[derive(Default)]
    struct PipeWorkerPermitGate {
        state: Mutex<PipeWorkerPermitState>,
        changed: std::sync::Condvar,
    }

    #[derive(Default)]
    struct PipeWorkerPermitState {
        entered: usize,
        active: usize,
        peak_active: usize,
        permits: usize,
    }

    impl PipeWorkerPermitGate {
        fn enter_and_wait(&self) {
            let mut state = self.state.lock().unwrap();
            state.entered += 1;
            state.active += 1;
            state.peak_active = state.peak_active.max(state.active);
            let permit = state.entered;
            self.changed.notify_all();
            while state.permits < permit {
                state = self.changed.wait(state).unwrap();
            }
            state.active -= 1;
            self.changed.notify_all();
        }

        fn wait_for_entered(&self, count: usize, timeout: Duration) -> bool {
            let deadline = Instant::now() + timeout;
            let mut state = self.state.lock().unwrap();
            while state.entered < count {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return false;
                }
                let (next, result) = self.changed.wait_timeout(state, remaining).unwrap();
                state = next;
                if result.timed_out() && state.entered < count {
                    return false;
                }
            }
            true
        }

        fn snapshot(&self) -> (usize, usize, usize) {
            let state = self.state.lock().unwrap();
            (state.entered, state.active, state.peak_active)
        }

        fn release_one(&self) {
            self.state.lock().unwrap().permits += 1;
            self.changed.notify_all();
        }

        fn release_all(&self) {
            self.state.lock().unwrap().permits = usize::MAX;
            self.changed.notify_all();
        }
    }

    #[derive(Clone)]
    struct PipeWorkerPermitFactory(Arc<PipeWorkerPermitGate>);

    impl WindowsWorkloadLifecycleProviderFactory for PipeWorkerPermitFactory {
        fn clone_box(&self) -> Box<dyn WindowsWorkloadLifecycleProviderFactory> {
            Box::new(self.clone())
        }

        fn get_provider_for_authorized_session(
            &self,
            _session: &AuthorizedWindowsSession,
        ) -> Box<dyn WorkloadGetProvider> {
            Box::new(GatedPipeWorkloadGetProvider)
        }

        fn submit_provider_for_authorized_session(
            &self,
            _session: &AuthorizedWindowsSession,
        ) -> Box<dyn WorkloadSubmitProvider> {
            Box::new(PipeWorkerPermitSubmitProvider(self.0.clone()))
        }

        fn stop_provider_for_authorized_session(
            &self,
            _session: &AuthorizedWindowsSession,
        ) -> Box<dyn WorkloadStopProvider> {
            Box::new(GatedPipeWorkloadStopProvider)
        }
    }

    struct PipeWorkerPermitSubmitProvider(Arc<PipeWorkerPermitGate>);

    impl WorkloadSubmitProvider for PipeWorkerPermitSubmitProvider {
        fn submit(
            &mut self,
            _session: &AppSessionContext,
            _request_id: &str,
            _request: &WorkloadSubmitRequest,
        ) -> Result<WorkloadMutationResponse, PipeBrokerFault> {
            self.0.enter_and_wait();
            Ok(WorkloadMutationResponse {
                disposition:
                    ozmaos_core_runtime_services::WorkloadMutationDisposition::DesiredCommitted,
                execution: ozmaos_core_runtime_services::WorkloadMutationExecution::Pending,
                store_revision: 1,
                workload_revision: 1,
                replayed: false,
            })
        }
    }

    struct PipeWorkerTestCleanup {
        gate: Arc<PipeWorkerPermitGate>,
        shutdown: Arc<std::sync::atomic::AtomicBool>,
        clients: Vec<thread::JoinHandle<()>>,
        server: Option<thread::JoinHandle<usize>>,
    }

    impl Drop for PipeWorkerTestCleanup {
        fn drop(&mut self) {
            self.gate.release_all();
            self.shutdown
                .store(true, std::sync::atomic::Ordering::Release);
            for client in self.clients.drain(..) {
                let _ = client.join();
            }
            if let Some(server) = self.server.take() {
                let _ = server.join();
            }
        }
    }

    #[derive(Default)]
    struct ExactRetryPipeState {
        inner: Mutex<ExactRetryPipeStateInner>,
        changed: std::sync::Condvar,
        effects: std::sync::atomic::AtomicUsize,
    }

    #[derive(Default)]
    struct ExactRetryPipeStateInner {
        first_entered: bool,
        retry_entered: bool,
        released: bool,
        in_flight: Option<(String, WorkloadSubmitRequest)>,
        receipt: Option<(String, WorkloadSubmitRequest, WorkloadMutationResponse)>,
    }

    impl ExactRetryPipeState {
        fn wait_for(
            &self,
            predicate: impl Fn(&ExactRetryPipeStateInner) -> bool,
            timeout: Duration,
        ) -> bool {
            let deadline = Instant::now() + timeout;
            let mut state = self.inner.lock().unwrap();
            while !predicate(&state) {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return false;
                }
                let (next, result) = self.changed.wait_timeout(state, remaining).unwrap();
                state = next;
                if result.timed_out() && !predicate(&state) {
                    return false;
                }
            }
            true
        }

        fn release_first(&self) {
            self.inner.lock().unwrap().released = true;
            self.changed.notify_all();
        }
    }

    #[derive(Clone)]
    struct ExactRetryPipeFactory(Arc<ExactRetryPipeState>);

    impl WindowsWorkloadLifecycleProviderFactory for ExactRetryPipeFactory {
        fn clone_box(&self) -> Box<dyn WindowsWorkloadLifecycleProviderFactory> {
            Box::new(self.clone())
        }

        fn get_provider_for_authorized_session(
            &self,
            _session: &AuthorizedWindowsSession,
        ) -> Box<dyn WorkloadGetProvider> {
            Box::new(GatedPipeWorkloadGetProvider)
        }

        fn submit_provider_for_authorized_session(
            &self,
            _session: &AuthorizedWindowsSession,
        ) -> Box<dyn WorkloadSubmitProvider> {
            Box::new(ExactRetryPipeSubmitProvider(self.0.clone()))
        }

        fn stop_provider_for_authorized_session(
            &self,
            _session: &AuthorizedWindowsSession,
        ) -> Box<dyn WorkloadStopProvider> {
            Box::new(GatedPipeWorkloadStopProvider)
        }
    }

    struct ExactRetryPipeSubmitProvider(Arc<ExactRetryPipeState>);

    impl WorkloadSubmitProvider for ExactRetryPipeSubmitProvider {
        fn submit(
            &mut self,
            _session: &AppSessionContext,
            request_id: &str,
            request: &WorkloadSubmitRequest,
        ) -> Result<WorkloadMutationResponse, PipeBrokerFault> {
            let mut state = self.0.inner.lock().unwrap();
            if let Some((receipt_id, receipt_request, response)) = &state.receipt {
                if receipt_id != request_id || receipt_request != request {
                    return Err(PipeBrokerFault::InvalidRequest);
                }
                return Ok(WorkloadMutationResponse {
                    replayed: true,
                    ..response.clone()
                });
            }
            if let Some((in_flight_id, in_flight_request)) = &state.in_flight {
                if in_flight_id != request_id || in_flight_request != request {
                    return Err(PipeBrokerFault::InvalidRequest);
                }
                state.retry_entered = true;
                self.0.changed.notify_all();
                while state.receipt.is_none() {
                    state = self.0.changed.wait(state).unwrap();
                }
                let (_, _, response) = state.receipt.as_ref().unwrap();
                return Ok(WorkloadMutationResponse {
                    replayed: true,
                    ..response.clone()
                });
            }

            state.in_flight = Some((request_id.to_owned(), request.clone()));
            state.first_entered = true;
            self.0.changed.notify_all();
            while !state.released {
                state = self.0.changed.wait(state).unwrap();
            }
            let response = WorkloadMutationResponse {
                disposition:
                    ozmaos_core_runtime_services::WorkloadMutationDisposition::DesiredCommitted,
                execution: ozmaos_core_runtime_services::WorkloadMutationExecution::Pending,
                store_revision: 1,
                workload_revision: 1,
                replayed: false,
            };
            state.receipt = Some((request_id.to_owned(), request.clone(), response.clone()));
            self.0
                .effects
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.0.changed.notify_all();
            Ok(response)
        }
    }

    fn spawn_gated_pipe_listener(
        pipe_name: String,
        authority: SignedCatalogSessionAuthority,
        mut bridge: CoreServicesRuntimeBridge<SqlitePrivateSettingsBackend>,
        max_workers: usize,
    ) -> (
        Arc<std::sync::atomic::AtomicBool>,
        thread::JoinHandle<usize>,
    ) {
        let shutting_down = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server_shutdown = shutting_down.clone();
        let server = thread::spawn(move || {
            let sddl: Vec<u16> = "D:P(A;;GA;;;WD)".encode_utf16().chain(Some(0)).collect();
            let mut descriptor = null_mut();
            assert_ne!(
                unsafe {
                    ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        sddl.as_ptr(),
                        SDDL_REVISION_1,
                        &mut descriptor,
                        null_mut(),
                    )
                },
                0
            );
            let _descriptor = SecurityDescriptorAllocation(descriptor);
            let descriptor = unsafe { &mut *descriptor.cast::<SECURITY_DESCRIPTOR>() };
            let mut security =
                unsafe { ServicePipeSecurity::from_raw_descriptor(descriptor).unwrap() };
            serve_core_runtime_listener_concurrent_until_with_exchange_timeout_and_observer(
                &pipe_name,
                &mut security,
                &authority,
                Instant::now() + Duration::from_secs(15),
                Duration::from_secs(10),
                || server_shutdown.load(std::sync::atomic::Ordering::Acquire),
                &mut bridge,
                max_workers,
                |_| {},
            )
            .unwrap()
        });
        (shutting_down, server)
    }

    fn gated_pipe_bridge(
        database_path: &Path,
        gate: Arc<PipeWorkloadSubmitGate>,
    ) -> CoreServicesRuntimeBridge<SqlitePrivateSettingsBackend> {
        CoreServicesRuntimeBridge::open_sqlite(
            database_path,
            HealthSnapshot {
                supervisor_generation: 4,
                desired_workloads: 0,
                workload_backend: "native_process_test".into(),
            },
        )
        .unwrap()
        .with_workload_lifecycle_provider_factory(GatedPipeWorkloadFactory(gate))
    }

    #[test]
    fn signed_named_pipe_get_completes_while_submit_is_blocked_in_core_provider() {
        let database = TestDatabase::new();
        let digest = "a".repeat(64);
        let authorized = workload_lifecycle_session()
            .with_allowed_workload_artifact_digests([digest.clone()])
            .unwrap();
        let entry = current_process_catalog_entry(authorized);
        let (authority, _catalog_directory) = signed_test_catalog_authority(entry);
        let pipe_name = format!(
            r"\\.\pipe\ozmaos-workload-concurrent-e2e-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let gate = Arc::new(PipeWorkloadSubmitGate::default());
        let bridge = gated_pipe_bridge(database.path(), gate.clone());
        let (shutting_down, server) =
            spawn_gated_pipe_listener(pipe_name.clone(), authority, bridge, 4);

        let submit_pipe_name = pipe_name.clone();
        let submit = thread::spawn(move || {
            named_pipe_exchange(
                &submit_pipe_name,
                2,
                json!({
                    "workload_id":"blocked-submit",
                    "expected_store_revision":0,
                    "backend":"native_process",
                    "artifact_digest":digest
                }),
            )
        });
        assert!(
            gate.wait_until_entered(Duration::from_secs(5)),
            "Submit did not reach its provider gate"
        );

        let get_pipe_name = pipe_name.clone();
        let (get_tx, get_rx) = std::sync::mpsc::channel();
        let get = thread::spawn(move || {
            let response =
                named_pipe_exchange(&get_pipe_name, 3, json!({"workload_id":"concurrent-get"}));
            let _ = get_tx.send(response);
        });

        let stop_pipe_name = pipe_name.clone();
        let (stop_tx, stop_rx) = std::sync::mpsc::channel();
        let stop = thread::spawn(move || {
            let response = named_pipe_exchange(
                &stop_pipe_name,
                4,
                json!({
                    "workload_id":"concurrent-stop",
                    "expected_workload_revision":1
                }),
            );
            let _ = stop_tx.send(response);
        });
        let get_result_before_release = get_rx.recv_timeout(Duration::from_secs(3)).ok();
        let stop_result_before_release = stop_rx.recv_timeout(Duration::from_secs(3)).ok();

        // Always release Submit before joining, including the serialized-path
        // failure case, so the listener can drain its workers cleanly.
        gate.release();
        let submit_response = submit.join().unwrap();
        let get_thread_result = get.join();
        let stop_thread_result = stop.join();
        shutting_down.store(true, std::sync::atomic::Ordering::Release);
        let accepted = server.join().unwrap();

        assert_eq!(accepted, 3);
        assert_eq!(
            submit_response["result"]["Ok"]["disposition"],
            "desired_committed"
        );
        assert!(
            get_thread_result.is_ok(),
            "concurrent Get client panicked before receiving its response"
        );
        assert!(
            stop_thread_result.is_ok(),
            "concurrent Stop client panicked before receiving its response"
        );
        let get_response = get_result_before_release
            .expect("authorized Get must complete while Submit is blocked in its provider");
        assert_eq!(
            get_response["result"]["Ok"]["desired"]["id"],
            "concurrent-get"
        );
        let stop_response = stop_result_before_release
            .expect("authorized Stop must complete while Submit is blocked in its provider");
        assert_eq!(
            stop_response["result"]["Ok"]["disposition"],
            "desired_committed"
        );
        assert_eq!(stop_response["result"]["Ok"]["execution"], "pending");
        assert_eq!(stop_response["result"]["Ok"]["workload_revision"], 2);
    }

    #[test]
    fn concurrent_listener_shutdown_interrupts_idle_client_prefix_wait() {
        let database = TestDatabase::new();
        let entry = current_process_catalog_entry(workload_lifecycle_session());
        let (authority, _catalog_directory) = signed_test_catalog_authority(entry);
        let pipe_name = format!(
            r"\\.\pipe\ozmaos-idle-prefix-shutdown-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let bridge =
            gated_pipe_bridge(database.path(), Arc::new(PipeWorkloadSubmitGate::default()));
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server_shutdown = shutdown.clone();
        let (connected_tx, connected_rx) = mpsc::sync_channel(1);
        let (prefix_shutdown_tx, prefix_shutdown_rx) = mpsc::sync_channel(1);
        let server_pipe_name = pipe_name.clone();
        let server = thread::spawn(move || {
            let sddl: Vec<u16> = "D:P(A;;GA;;;WD)".encode_utf16().chain(Some(0)).collect();
            let mut descriptor = null_mut();
            assert_ne!(
                unsafe {
                    ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        sddl.as_ptr(),
                        SDDL_REVISION_1,
                        &mut descriptor,
                        null_mut(),
                    )
                },
                0
            );
            let _descriptor = SecurityDescriptorAllocation(descriptor);
            let descriptor = unsafe { &mut *descriptor.cast::<SECURITY_DESCRIPTOR>() };
            let mut security =
                unsafe { ServicePipeSecurity::from_raw_descriptor(descriptor).unwrap() };
            let mut bridge = bridge;
            serve_core_runtime_listener_concurrent_until_with_exchange_timeout_and_observer(
                &server_pipe_name,
                &mut security,
                &authority,
                Instant::now() + Duration::from_secs(15),
                Duration::from_secs(10),
                || server_shutdown.load(std::sync::atomic::Ordering::Acquire),
                &mut bridge,
                2,
                |stage| {
                    if stage == "client-connected" {
                        let _ = connected_tx.try_send(());
                    } else if stage == "shutdown-during-client-prefix" {
                        let _ = prefix_shutdown_tx.try_send(());
                    }
                },
            )
            .unwrap()
        });

        let stalled_client = open_test_pipe(&pipe_name);
        connected_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("server must accept the stalled client");
        let stop_started = Instant::now();
        shutdown.store(true, std::sync::atomic::Ordering::Release);
        assert!(
            prefix_shutdown_rx
                .recv_timeout(Duration::from_secs(2))
                .is_ok(),
            "idle frame prefix did not observe shutdown promptly"
        );
        assert!(
            stop_started.elapsed() < Duration::from_secs(2),
            "idle frame prefix delayed listener shutdown: {:?}",
            stop_started.elapsed()
        );
        drop(stalled_client);
        assert_eq!(server.join().unwrap(), 0);
    }

    #[test]
    fn concurrent_pipe_listener_queues_at_worker_limit_and_accepts_after_release() {
        let database = TestDatabase::new();
        let digest = "a".repeat(64);
        let authorized = workload_lifecycle_session()
            .with_allowed_workload_artifact_digests([digest.clone()])
            .unwrap();
        let entry = current_process_catalog_entry(authorized);
        let (authority, _catalog_directory) = signed_test_catalog_authority(entry);
        let pipe_name = format!(
            r"\\.\pipe\ozmaos-workload-saturation-e2e-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let gate = Arc::new(PipeWorkloadSubmitGate::default());
        let bridge = gated_pipe_bridge(database.path(), gate.clone());
        let (shutting_down, server) =
            spawn_gated_pipe_listener(pipe_name.clone(), authority, bridge, 1);

        let submit_pipe_name = pipe_name.clone();
        let submit = thread::spawn(move || {
            named_pipe_exchange(
                &submit_pipe_name,
                2,
                json!({
                    "workload_id":"saturated-submit",
                    "expected_store_revision":0,
                    "backend":"native_process",
                    "artifact_digest":digest
                }),
            )
        });
        assert!(
            gate.wait_until_entered(Duration::from_secs(5)),
            "Submit did not reach its provider gate"
        );

        let get_pipe_name = pipe_name.clone();
        let (get_started_tx, get_started_rx) = std::sync::mpsc::channel();
        let (get_sent_tx, get_sent_rx) = std::sync::mpsc::channel();
        let (get_response_tx, get_response_rx) = std::sync::mpsc::channel();
        let get = thread::spawn(move || {
            get_started_tx.send(()).unwrap();
            let mut pipe = open_test_pipe(&get_pipe_name);
            pipe.write_all(&pipe_request(3, json!({"workload_id":"queued-get"})))
                .unwrap();
            get_sent_tx.send(()).unwrap();
            let mut prefix = [0; 4];
            pipe.read_exact(&mut prefix).unwrap();
            let length = u32::from_be_bytes(prefix) as usize;
            let mut body = vec![0; length];
            pipe.read_exact(&mut body).unwrap();
            get_response_tx
                .send(serde_json::from_slice::<Value>(&body).unwrap())
                .unwrap();
        });
        get_started_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("Get client did not start connecting");
        get_sent_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("Get client did not send its queued request");
        assert!(
            get_response_rx
                .recv_timeout(Duration::from_millis(250))
                .is_err(),
            "worker saturation must keep the queued Get from completing"
        );

        gate.release();
        let submit_response = submit.join().unwrap();
        get.join().unwrap();
        let get_response = get_response_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("queued Get did not complete after worker capacity returned");
        shutting_down.store(true, std::sync::atomic::Ordering::Release);
        assert_eq!(server.join().unwrap(), 2);
        assert_eq!(
            submit_response["result"]["Ok"]["disposition"],
            "desired_committed"
        );
        assert_eq!(get_response["result"]["Ok"]["desired"]["id"], "queued-get");
    }

    #[test]
    fn signed_pipe_listener_saturates_eight_workers_then_drains_on_shutdown() {
        const SERVICE_WORKER_LIMIT: usize = 8;

        let database = TestDatabase::new();
        let digest = "a".repeat(64);
        let authorized = workload_lifecycle_session()
            .with_allowed_workload_artifact_digests([digest.clone()])
            .unwrap();
        let entry = current_process_catalog_entry(authorized);
        let (authority, _catalog_directory) = signed_test_catalog_authority(entry);
        let pipe_name = format!(
            r"\\.\pipe\ozmaos-workload-eight-worker-e2e-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let gate = Arc::new(PipeWorkerPermitGate::default());
        let bridge = CoreServicesRuntimeBridge::open_sqlite(
            database.path(),
            HealthSnapshot {
                supervisor_generation: 4,
                desired_workloads: 0,
                workload_backend: "native_process_worker_cap_test".into(),
            },
        )
        .unwrap()
        .with_workload_lifecycle_provider_factory(PipeWorkerPermitFactory(gate.clone()));
        let (shutdown, server) =
            spawn_gated_pipe_listener(pipe_name.clone(), authority, bridge, SERVICE_WORKER_LIMIT);
        let mut cleanup = PipeWorkerTestCleanup {
            gate: gate.clone(),
            shutdown: shutdown.clone(),
            clients: Vec::with_capacity(SERVICE_WORKER_LIMIT + 1),
            server: Some(server),
        };

        let (responses_tx, responses_rx) = std::sync::mpsc::channel();
        for index in 0..SERVICE_WORKER_LIMIT {
            let client_pipe_name = pipe_name.clone();
            let client_responses = responses_tx.clone();
            let payload = json!({
                "workload_id":format!("worker-{index}"),
                "expected_store_revision":0,
                "backend":"native_process",
                "artifact_digest":digest
            });
            cleanup.clients.push(thread::spawn(move || {
                let response = named_pipe_exchange(&client_pipe_name, 2, payload);
                let _ = client_responses.send((index, response));
            }));
        }

        assert!(
            gate.wait_for_entered(SERVICE_WORKER_LIMIT, Duration::from_secs(10)),
            "the service worker cap did not admit all first eight Submit requests"
        );
        assert_eq!(
            gate.snapshot(),
            (
                SERVICE_WORKER_LIMIT,
                SERVICE_WORKER_LIMIT,
                SERVICE_WORKER_LIMIT
            ),
            "the first eight Submit providers should be simultaneously blocked"
        );

        let ninth_pipe_name = pipe_name.clone();
        let (ninth_sent_tx, ninth_sent_rx) = std::sync::mpsc::channel();
        let (ninth_response_tx, ninth_response_rx) = std::sync::mpsc::channel();
        cleanup.clients.push(thread::spawn(move || {
            let mut pipe = open_test_pipe(&ninth_pipe_name);
            let payload = json!({
                "workload_id":"worker-8",
                "expected_store_revision":0,
                "backend":"native_process",
                "artifact_digest":"a".repeat(64)
            });
            pipe.write_all(&pipe_request(2, payload)).unwrap();
            let _ = ninth_sent_tx.send(());
            let mut prefix = [0; 4];
            pipe.read_exact(&mut prefix).unwrap();
            let length = u32::from_be_bytes(prefix) as usize;
            let mut body = vec![0; length];
            pipe.read_exact(&mut body).unwrap();
            let _ = ninth_response_tx.send(serde_json::from_slice::<Value>(&body).unwrap());
        }));
        ninth_sent_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("ninth signed Submit did not reach the pipe while saturated");
        assert_eq!(
            gate.snapshot(),
            (
                SERVICE_WORKER_LIMIT,
                SERVICE_WORKER_LIMIT,
                SERVICE_WORKER_LIMIT
            ),
            "the ninth request must not enter a provider before a worker frees"
        );
        assert!(
            ninth_response_rx
                .recv_timeout(Duration::from_millis(250))
                .is_err(),
            "the ninth Submit must not receive a response while the worker cap is full"
        );

        gate.release_one();
        let first_response = responses_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("releasing one permit did not complete an original Submit");
        cleanup.clients.retain(|client| !client.is_finished());
        assert!(
            gate.wait_for_entered(SERVICE_WORKER_LIMIT + 1, Duration::from_secs(5)),
            "ninth Submit did not enter after one worker slot freed"
        );
        assert_eq!(
            gate.snapshot(),
            (
                SERVICE_WORKER_LIMIT + 1,
                SERVICE_WORKER_LIMIT,
                SERVICE_WORKER_LIMIT
            ),
            "the listener must keep peak provider concurrency at exactly eight"
        );
        assert!(
            ninth_response_rx
                .recv_timeout(Duration::from_millis(250))
                .is_err(),
            "the ninth Submit must remain pending inside its provider"
        );

        shutdown.store(true, std::sync::atomic::Ordering::Release);
        thread::sleep(Duration::from_millis(250));
        assert!(
            cleanup
                .server
                .as_ref()
                .is_some_and(|server| !server.is_finished()),
            "listener shutdown must wait for all eight remaining blocked workers"
        );

        gate.release_all();
        let ninth_response = ninth_response_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("ninth Submit did not complete after releasing all permits");
        let mut completed = vec![first_response];
        for _ in 1..SERVICE_WORKER_LIMIT {
            completed.push(
                responses_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("an original Submit response was lost during listener drain"),
            );
        }
        for client in cleanup.clients.drain(..) {
            client.join().unwrap();
        }
        let accepted = cleanup.server.take().unwrap().join().unwrap();

        assert_eq!(accepted, SERVICE_WORKER_LIMIT + 1);
        assert_eq!(completed.len(), SERVICE_WORKER_LIMIT);
        assert!(completed.iter().all(|(_, response)| {
            response["result"]["Ok"]["disposition"] == "desired_committed"
        }));
        assert_eq!(
            ninth_response["result"]["Ok"]["disposition"],
            "desired_committed"
        );
        assert_eq!(gate.snapshot(), (9, 0, 8));
    }

    #[test]
    fn concurrent_pipe_listener_drains_blocked_worker_before_shutdown_returns() {
        let database = TestDatabase::new();
        let digest = "a".repeat(64);
        let authorized = workload_lifecycle_session()
            .with_allowed_workload_artifact_digests([digest.clone()])
            .unwrap();
        let entry = current_process_catalog_entry(authorized);
        let (authority, _catalog_directory) = signed_test_catalog_authority(entry);
        let pipe_name = format!(
            r"\\.\pipe\ozmaos-workload-drain-e2e-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let gate = Arc::new(PipeWorkloadSubmitGate::default());
        let bridge = gated_pipe_bridge(database.path(), gate.clone());
        let (shutting_down, server) =
            spawn_gated_pipe_listener(pipe_name.clone(), authority, bridge, 2);
        let (server_done_tx, server_done_rx) = std::sync::mpsc::channel();
        let server = thread::spawn(move || {
            let accepted = server.join().unwrap();
            let _ = server_done_tx.send(accepted);
        });

        let submit_pipe_name = pipe_name.clone();
        let submit = thread::spawn(move || {
            named_pipe_exchange(
                &submit_pipe_name,
                2,
                json!({
                    "workload_id":"shutdown-submit",
                    "expected_store_revision":0,
                    "backend":"native_process",
                    "artifact_digest":digest
                }),
            )
        });
        assert!(
            gate.wait_until_entered(Duration::from_secs(5)),
            "Submit did not reach its provider gate"
        );
        shutting_down.store(true, std::sync::atomic::Ordering::Release);
        assert!(
            server_done_rx
                .recv_timeout(Duration::from_millis(250))
                .is_err(),
            "listener returned while its authorized Submit worker was blocked"
        );

        gate.release();
        let submit_response = submit.join().unwrap();
        let accepted = server_done_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("listener did not return after the blocked worker drained");
        server.join().unwrap();
        assert_eq!(accepted, 1);
        assert_eq!(
            submit_response["result"]["Ok"]["disposition"],
            "desired_committed"
        );
    }

    #[test]
    fn signed_concurrent_pipe_exact_submit_retry_waits_and_replays_core_receipt() {
        let settings_database = TestDatabase::new();
        let digest = "a".repeat(64);
        let authorized = workload_lifecycle_session()
            .with_allowed_workload_artifact_digests([digest.clone()])
            .unwrap();
        let entry = current_process_catalog_entry(authorized);
        let (authority, _catalog_directory) = signed_test_catalog_authority(entry);
        let pipe_name = format!(
            r"\\.\pipe\ozmaos-workload-exact-retry-e2e-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let retry_state = Arc::new(ExactRetryPipeState::default());
        let bridge = CoreServicesRuntimeBridge::open_sqlite(
            settings_database.path(),
            HealthSnapshot {
                supervisor_generation: 4,
                desired_workloads: 0,
                workload_backend: "native_process_test".into(),
            },
        )
        .unwrap()
        .with_workload_lifecycle_provider_factory(ExactRetryPipeFactory(retry_state.clone()));
        let (shutting_down, server) =
            spawn_gated_pipe_listener(pipe_name.clone(), authority, bridge, 4);

        let payload = json!({
            "workload_id":"exact-retry-workload",
            "expected_store_revision":0,
            "backend":"native_process",
            "artifact_digest":digest
        });
        let first_pipe_name = pipe_name.clone();
        let first_payload = payload.clone();
        let (first_tx, first_rx) = std::sync::mpsc::channel();
        let first = thread::spawn(move || {
            let response = named_pipe_exchange(&first_pipe_name, 2, first_payload);
            let _ = first_tx.send(response);
        });
        if !retry_state.wait_for(|state| state.first_entered, Duration::from_secs(5)) {
            retry_state.release_first();
            shutting_down.store(true, std::sync::atomic::Ordering::Release);
            let _ = first.join();
            let _ = server.join();
            panic!("first signed Submit did not reach the Core provider gate");
        }

        let retry_pipe_name = pipe_name.clone();
        let (retry_tx, retry_rx) = std::sync::mpsc::channel();
        let retry = thread::spawn(move || {
            let response = named_pipe_exchange(&retry_pipe_name, 2, payload);
            let _ = retry_tx.send(response);
        });
        if !retry_state.wait_for(|state| state.retry_entered, Duration::from_secs(5)) {
            retry_state.release_first();
            let _ = first.join();
            let _ = retry.join();
            shutting_down.store(true, std::sync::atomic::Ordering::Release);
            let _ = server.join();
            panic!("exact signed retry did not reach the Core provider's in-flight request");
        }
        let early_retry_response = retry_rx.recv_timeout(Duration::from_millis(250)).ok();
        let retry_completed_early = early_retry_response.is_some();

        retry_state.release_first();
        let first_response = first_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("first signed Submit did not return after gate release");
        let retry_response = match early_retry_response {
            Some(response) => response,
            None => retry_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("exact signed retry did not replay the Core receipt"),
        };
        first.join().unwrap();
        retry.join().unwrap();
        assert!(
            !retry_completed_early,
            "exact retry must wait for the first in-flight Submit"
        );
        assert_eq!(first_response["result"]["Ok"]["replayed"], false);
        assert_eq!(retry_response["result"]["Ok"]["replayed"], true);
        assert_eq!(
            first_response["result"]["Ok"]["store_revision"],
            retry_response["result"]["Ok"]["store_revision"]
        );
        assert_eq!(
            first_response["result"]["Ok"]["workload_revision"],
            retry_response["result"]["Ok"]["workload_revision"]
        );
        assert_eq!(
            retry_state
                .effects
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        shutting_down.store(true, std::sync::atomic::Ordering::Release);
        assert_eq!(server.join().unwrap(), 2);
    }

    #[test]
    fn signed_catalog_authority_rejects_ambiguous_matching_peer_entries() {
        let allowed = "a".repeat(64);
        let other = "b".repeat(64);
        let mut first = current_process_catalog_entry(workload_lifecycle_session());
        first.allowed_workload_artifact_digests = vec![allowed];
        let mut conflicting = first.clone();
        conflicting.allowed_workload_artifact_digests = vec![other];
        let (authority, _catalog_directory) =
            signed_test_catalog_authority_with_entries(vec![first, conflicting]);

        assert_eq!(
            authority.authorize(&authenticated_current_peer()),
            Err(AuthorityDenied)
        );
    }

    #[test]
    fn signed_catalog_without_log_backend_filters_optional_log_grants() {
        let mut session = workload_lifecycle_session();
        session.context.session_log_limits = Some(ozmaos_session_contracts::SessionLogLimits {
            max_record_bytes: 8 * 1024,
            max_records_per_minute: 100,
            max_total_bytes_per_minute: 1024 * 1024,
        });
        session
            .granted_capabilities
            .insert(windows_logs::LOG_APPEND_CAPABILITY.to_owned());
        session
            .granted_capabilities
            .insert(windows_logs::LOG_READ_CAPABILITY.to_owned());
        session
            .granted_capabilities
            .insert(PRIVATE_SETTINGS_CAPABILITY.to_owned());
        session.allowed_operations.extend([20, 21, 22]);
        let entry = current_process_catalog_entry(session);
        let (authority, _catalog_directory) = signed_test_catalog_authority(entry);
        let peer = authenticated_current_peer();

        let authorized_without_backend = authority.authorize(&peer).unwrap();
        assert!(authorized_without_backend
            .granted_capabilities
            .contains(PRIVATE_SETTINGS_CAPABILITY));
        assert!(!authorized_without_backend
            .granted_capabilities
            .contains(windows_logs::LOG_APPEND_CAPABILITY));
        assert!(!authorized_without_backend
            .granted_capabilities
            .contains(windows_logs::LOG_READ_CAPABILITY));
        assert!(!authorized_without_backend.allowed_operations.contains(&20));
        assert!(!authorized_without_backend.allowed_operations.contains(&21));
        assert!(!authorized_without_backend.allowed_operations.contains(&22));
        assert!(!authorized_without_backend.allowed_operations.contains(&44));
        assert!(!authorized_without_backend.allowed_operations.contains(&45));
        assert_eq!(authorized_without_backend.context.session_log_limits, None);

        let enabled_authority = authority.with_log_backend_available(true);
        let authorized = enabled_authority.authorize(&peer).unwrap();
        assert!(authorized
            .granted_capabilities
            .contains(windows_logs::LOG_APPEND_CAPABILITY));
        assert!(authorized
            .granted_capabilities
            .contains(windows_logs::LOG_READ_CAPABILITY));
        assert!(authorized.allowed_operations.contains(&20));
        assert!(authorized.allowed_operations.contains(&21));
        assert!(authorized.allowed_operations.contains(&22));
        assert!(authorized.allowed_operations.contains(&44));
        assert!(authorized.allowed_operations.contains(&45));

        let mut mismatched_session = workload_lifecycle_session();
        mismatched_session.context.session_log_limits =
            Some(ozmaos_session_contracts::SessionLogLimits {
                max_record_bytes: 8 * 1024,
                max_records_per_minute: 100,
                max_total_bytes_per_minute: 1024 * 1024,
            });
        mismatched_session
            .granted_capabilities
            .insert(windows_logs::LOG_APPEND_CAPABILITY.to_owned());
        mismatched_session.allowed_operations.extend([21, 22]);
        let mismatched_entry = current_process_catalog_entry(mismatched_session);
        let (mismatched_authority, _catalog_directory) =
            signed_test_catalog_authority(mismatched_entry);
        assert_eq!(
            mismatched_authority
                .with_log_backend_available(true)
                .authorize(&peer),
            Err(AuthorityDenied)
        );
    }

    #[test]
    fn signed_named_pipe_workload_denials_precede_process_effects() {
        let database = TestDatabase::new();
        let (launch, digest) = development_ping_launch();
        let ungranted_digest = "0".repeat(64);
        let ungranted_launch = NativeProcessLaunch {
            image: PathBuf::from(r"C:\ozmaos-missing-ungranted-artifact.exe"),
            arguments: Vec::new(),
            working_directory: None,
            resource_limits: WindowsJobResourceLimits::default(),
        };
        let registry = NativeProcessLaunchRegistry::with_trusted_root(
            workload_process::configured_test_launch_root(),
            [
                (digest.clone(), launch),
                (ungranted_digest.clone(), ungranted_launch),
            ],
        );
        let mut manager = WindowsWorkloadProcessManager::new(registry);
        let base = workload_lifecycle_session()
            .with_allowed_workload_artifact_digests([digest.clone()])
            .unwrap();
        let default_deny = workload_lifecycle_session();
        let default_denied = signed_workload_lifecycle_exchange(
            database.path(),
            manager.clone(),
            default_deny.clone(),
            &[(
                2,
                json!({
                    "workload_id":"default-denied",
                    "expected_store_revision":0,
                    "backend":"native_process",
                    "artifact_digest":digest
                }),
            )],
        );
        assert_eq!(default_denied[0]["result"]["Err"], "not_found");
        assert_eq!(
            manager.get(&default_deny.context, "default-denied"),
            Err(PipeBrokerFault::NotFound)
        );
        assert_eq!(manager.image_verification_attempts_for_test(), 0);

        let submit = json!({
            "workload_id":"denied-workload",
            "expected_store_revision":0,
            "backend":"native_process",
            "artifact_digest":digest
        });

        let mut missing_operation = base.clone();
        missing_operation.allowed_operations.remove(&2);
        let denied = signed_workload_lifecycle_exchange(
            database.path(),
            manager.clone(),
            missing_operation,
            &[(2, submit.clone())],
        );
        assert_eq!(denied[0]["result"]["Err"], "denied");
        assert_eq!(
            manager.get(&base.context, "denied-workload"),
            Err(PipeBrokerFault::NotFound)
        );

        let mut missing_capability = base.clone();
        missing_capability
            .granted_capabilities
            .remove(ozmaos_core_runtime_services::WORKLOAD_SUBMIT_CAPABILITY);
        let denied = signed_workload_lifecycle_exchange(
            database.path(),
            manager.clone(),
            missing_capability,
            &[(2, submit.clone())],
        );
        assert_eq!(denied[0]["result"]["Err"], "denied");
        assert_eq!(
            manager.get(&base.context, "denied-workload"),
            Err(PipeBrokerFault::NotFound)
        );

        let mut caller_selected_process = submit;
        caller_selected_process["executable_path"] = json!(r"C:\caller.exe");
        let invalid = signed_workload_lifecycle_exchange(
            database.path(),
            manager.clone(),
            base.clone(),
            &[(2, caller_selected_process)],
        );
        assert_eq!(invalid[0]["result"]["Err"], "invalid_request");
        assert_eq!(
            manager.get(&base.context, "denied-workload"),
            Err(PipeBrokerFault::NotFound)
        );

        let unknown_digest = signed_workload_lifecycle_exchange(
            database.path(),
            manager.clone(),
            base.clone(),
            &[(
                2,
                json!({
                    "workload_id":"unknown-launch",
                    "expected_store_revision":0,
                    "backend":"native_process",
                    "artifact_digest":"f".repeat(64)
                }),
            )],
        );
        assert_eq!(unknown_digest[0]["result"]["Err"], "not_found");
        assert_eq!(
            manager.get(&base.context, "unknown-launch"),
            Err(PipeBrokerFault::NotFound)
        );

        let ungranted = signed_workload_lifecycle_exchange(
            database.path(),
            manager.clone(),
            base.clone(),
            &[(
                2,
                json!({
                    "workload_id":"cross-app-launch",
                    "expected_store_revision":0,
                    "backend":"native_process",
                    "artifact_digest":ungranted_digest
                }),
            )],
        );
        assert_eq!(ungranted[0]["result"]["Err"], "not_found");
        assert_eq!(
            manager.get(&base.context, "cross-app-launch"),
            Err(PipeBrokerFault::NotFound)
        );
        assert_eq!(manager.image_verification_attempts_for_test(), 0);
        assert_eq!(manager.launch_count_for_test(), 0);
    }

    #[test]
    fn workload_get_fails_closed_for_missing_or_stale_authenticated_peer_binding() {
        fn dispatch_direct(session: AuthorizedWindowsSession) -> Result<Value, PipeBrokerFault> {
            let factory =
                DevelopmentWindowsSelfWorkloadGetProviderFactory::new(session.context.clone())
                    .unwrap();
            let provider = BoxedWorkloadGetProvider(factory.for_authorized_session(&session));
            let request = BrokerRequest {
                protocol_version: PROTOCOL_VERSION,
                request_id: "workload-get-peer-test".into(),
                operation: Operation::WorkloadGet,
                payload: StrictJson(json!({"workload_id":"dashboard-self"})),
            };
            let context = AuthorizedRequestContext::authorize(
                session.context.clone(),
                &request,
                [Operation::WorkloadGet],
                [ozmaos_core_runtime_services::workload_get::WORKLOAD_GET_CAPABILITY.to_owned()],
            )
            .unwrap();
            let mut handler = CoreWorkloadGetHandler::new(provider);
            let result = handler.handle(&context, &request);
            // Provider denial is masked to the same NotFound used for foreign
            // or unknown workload IDs.
            result
        }

        let unbound = workload_get_session();
        assert_eq!(dispatch_direct(unbound), Err(PipeBrokerFault::NotFound));

        let mut stale = workload_get_session();
        let mut peer = authenticated_current_peer();
        peer.process_created_filetime = peer.process_created_filetime.saturating_add(1);
        stale.validated_peer = Some(peer);
        assert_eq!(dispatch_direct(stale), Err(PipeBrokerFault::NotFound));
    }

    #[test]
    fn named_pipe_signed_catalog_denies_mismatched_process_before_core_or_sqlite_effects() {
        let database = TestDatabase::new();
        let mut authorized = session("app-instance-pipe-mismatched-peer", true);
        authorized.allowed_operations.insert(1);
        let mut entry = current_process_catalog_entry(authorized);
        entry.process_created_filetime = entry.process_created_filetime.saturating_add(1);
        let (authority, _catalog_directory) = signed_test_catalog_authority(entry);
        let pipe_name = format!(
            r"\\.\pipe\ozmaos-settings-peer-denial-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let name_for_server = pipe_name.clone();
        let database_for_server = database.path().to_owned();
        let server = thread::spawn(move || {
            let sddl: Vec<u16> = "D:P(A;;GA;;;WD)".encode_utf16().chain(Some(0)).collect();
            let mut descriptor = null_mut();
            assert_ne!(
                unsafe {
                    ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        sddl.as_ptr(),
                        SDDL_REVISION_1,
                        &mut descriptor,
                        null_mut(),
                    )
                },
                0
            );
            let _descriptor = SecurityDescriptorAllocation(descriptor);
            let descriptor = unsafe { &mut *descriptor.cast::<SECURITY_DESCRIPTOR>() };
            let mut security =
                unsafe { ServicePipeSecurity::from_raw_descriptor(descriptor).unwrap() };
            match create_and_accept_authorized_pipe_with_timeout(
                &name_for_server,
                &mut security,
                &authority,
                Duration::from_secs(5),
            ) {
                Ok(connection) => {
                    let mut bridge = CoreServicesRuntimeBridge::open_sqlite(
                        &database_for_server,
                        HealthSnapshot {
                            supervisor_generation: 1,
                            desired_workloads: 0,
                            workload_backend: "unconfigured".into(),
                        },
                    )
                    .unwrap();
                    connection
                        .serve_one_request_with_bridge(
                            Instant::now() + Duration::from_secs(5),
                            &mut bridge,
                        )
                        .unwrap();
                    None
                }
                Err(error) => Some(error),
            }
        });

        let mut pipe = open_test_pipe(&pipe_name);
        // The accept boundary consumes one zero length-prefix byte before
        // impersonation so Windows can impersonate this client reliably. It
        // must reject the mismatched process creation time before dispatching
        // this valid settings mutation. If accepted, the server would route it
        // through CoreSettingsHandler into the real SQLite provider.
        let mutation = pipe_request(
            6,
            json!({"key":"theme","value":"must-not-commit","expected_revision":0}),
        );
        assert_eq!(mutation[0], 0);
        pipe.write_all(&mutation[..1]).unwrap();
        // The server may close immediately after the authority rejects this
        // client, so a broken-pipe write is also an expected denial outcome.
        let _ = pipe.write_all(&mutation[1..]);
        assert_eq!(
            server.join().unwrap(),
            Some(HostBoundaryError::AuthorityRejected)
        );
        drop(pipe);

        let mut backend = SqlitePrivateSettingsBackend::open(database.path()).unwrap();
        let scope = PrivateSettingsScope {
            app_id: "org.ozma.sqlite-test".into(),
            namespace: "org.ozma.sqlite-test.private".into(),
            app_instance: "app-instance-pipe-mismatched-peer".into(),
            limits: ManifestSettingsLimits {
                max_value_bytes: 64,
                max_total_bytes: Some(256),
            },
            instance_continuity_authorized: true,
        };
        assert_eq!(
            backend.get(&scope, "theme"),
            Err(PrivateSettingsBackendError::NotFound),
            "mismatched peer must be denied before settings provider effects"
        );
    }

    #[test]
    fn named_pipe_authorized_entry_routes_preserve_scope_and_payload_for_core() {
        let mut authorized = session("app-instance-entry-pipe-e2e", false);
        authorized.allowed_operations = BTreeSet::from([35, 36]);
        authorized
            .granted_capabilities
            .insert(OZMAFS_READ_CAPABILITY.to_owned());
        let authority = PipeTestAuthority(authorized);
        let pipe_name = format!(
            r"\\.\pipe\ozmaos-entry-e2e-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let name_for_server = pipe_name.clone();
        let server = thread::spawn(move || {
            let sddl: Vec<u16> = "D:P(A;;GA;;;WD)".encode_utf16().chain(Some(0)).collect();
            let mut descriptor = null_mut();
            assert_ne!(
                unsafe {
                    ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        sddl.as_ptr(),
                        SDDL_REVISION_1,
                        &mut descriptor,
                        null_mut(),
                    )
                },
                0
            );
            let _descriptor = SecurityDescriptorAllocation(descriptor);
            let descriptor = unsafe { &mut *descriptor.cast::<SECURITY_DESCRIPTOR>() };
            let mut security =
                unsafe { ServicePipeSecurity::from_raw_descriptor(descriptor).unwrap() };
            let mut bridge = PipeCoreSpy::default();
            serve_pipe_request(&name_for_server, &authority, &mut security, &mut bridge);
            serve_pipe_request(&name_for_server, &authority, &mut security, &mut bridge);
            bridge.0
        });

        let lookup = named_pipe_exchange(&pipe_name, 35, json!({"path":"/docs/readme.md"}));
        assert_eq!(
            lookup["result"]["Ok"],
            json!({
                "owner":"owner-sqlite-test",
                "operation":35,
                "payload":{"path":"/docs/readme.md"}
            })
        );
        let cursor = json!({
            "owner":"owner-sqlite-test",
            "watermark":9,
            "after_sequence":14
        });
        let feed = named_pipe_exchange(&pipe_name, 36, json!({"cursor":cursor,"limit":8}));
        assert_eq!(
            feed["result"]["Ok"],
            json!({
                "owner":"owner-sqlite-test",
                "operation":36,
                "payload":{"cursor":{
                    "owner":"owner-sqlite-test",
                    "watermark":9,
                    "after_sequence":14
                },"limit":8}
            })
        );
        assert_eq!(server.join().unwrap(), 2);
    }

    #[test]
    fn named_pipe_entry_route_denies_missing_read_capability_before_core_dispatch() {
        let mut authorized = session("app-instance-entry-denial", false);
        authorized.allowed_operations = BTreeSet::from([35]);
        authorized
            .granted_capabilities
            .remove(OZMAFS_READ_CAPABILITY);
        let authority = PipeTestAuthority(authorized);
        let pipe_name = format!(
            r"\\.\pipe\ozmaos-entry-denial-{}",
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let name_for_server = pipe_name.clone();
        let server = thread::spawn(move || {
            let sddl: Vec<u16> = "D:P(A;;GA;;;WD)".encode_utf16().chain(Some(0)).collect();
            let mut descriptor = null_mut();
            assert_ne!(
                unsafe {
                    ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        sddl.as_ptr(),
                        SDDL_REVISION_1,
                        &mut descriptor,
                        null_mut(),
                    )
                },
                0
            );
            let _descriptor = SecurityDescriptorAllocation(descriptor);
            let descriptor = unsafe { &mut *descriptor.cast::<SECURITY_DESCRIPTOR>() };
            let mut security =
                unsafe { ServicePipeSecurity::from_raw_descriptor(descriptor).unwrap() };
            let mut bridge = PipeCoreSpy::default();
            serve_pipe_request(&name_for_server, &authority, &mut security, &mut bridge);
            bridge.0
        });

        let response = named_pipe_exchange(&pipe_name, 35, json!({"path":"/docs/readme.md"}));
        assert_eq!(response["result"]["Err"], "denied");
        assert_eq!(server.join().unwrap(), 0);
    }

    struct LoseReplyOnce<'a> {
        backend: &'a mut SqlitePrivateSettingsBackend,
        lose_next: bool,
    }

    impl PrivateSettingsBackend for LoseReplyOnce<'_> {
        fn get(
            &mut self,
            scope: &PrivateSettingsScope,
            key: &str,
        ) -> Result<PrivateSetting, PrivateSettingsBackendError> {
            self.backend.get(scope, key)
        }

        fn put(
            &mut self,
            scope: &PrivateSettingsScope,
            request_id: &str,
            key: &str,
            value: &Value,
            expected_revision: u64,
        ) -> Result<PrivateSettingsReceipt, PrivateSettingsBackendError> {
            let receipt = self
                .backend
                .put(scope, request_id, key, value, expected_revision)?;
            if self.lose_next {
                self.lose_next = false;
                return Err(PrivateSettingsBackendError::OutcomeUncertain);
            }
            Ok(receipt)
        }

        fn lookup_receipt(
            &mut self,
            scope: &PrivateSettingsScope,
            request_id: &str,
        ) -> Result<Option<PrivateSettingsReceipt>, PrivateSettingsBackendError> {
            self.backend.lookup_receipt(scope, request_id)
        }
    }

    #[test]
    fn sqlite_put_get_and_reopen_persist_scope_values_and_receipts() {
        let database = TestDatabase::new();
        let authorized = session("app-instance-sqlite", true);
        let id = request_id('a');
        {
            let mut backend = SqlitePrivateSettingsBackend::open(database.path()).unwrap();
            let receipt =
                dispatch_private_settings(&authorized, &id, 6, &payload("dark", 0), &mut backend)
                    .unwrap();
            assert_eq!(receipt, json!({"request_id":id,"revision":1}));
            let setting = dispatch_private_settings(
                &authorized,
                &request_id('b'),
                5,
                &json!({"key":"theme"}),
                &mut backend,
            )
            .unwrap();
            assert_eq!(setting, json!({"revision":1,"value":"dark"}));
            let synchronous: i64 = backend
                .connection
                .query_row("PRAGMA synchronous", [], |row| row.get(0))
                .unwrap();
            assert_eq!(synchronous, 2, "SQLite FULL sync must be active");
        }
        let mut reopened = SqlitePrivateSettingsBackend::open(database.path()).unwrap();
        let setting = dispatch_private_settings(
            &authorized,
            &request_id('c'),
            5,
            &json!({"key":"theme"}),
            &mut reopened,
        )
        .unwrap();
        assert_eq!(setting, json!({"revision":1,"value":"dark"}));
        let receipt =
            dispatch_private_settings(&authorized, &id, 6, &payload("dark", 0), &mut reopened)
                .unwrap();
        assert_eq!(receipt, json!({"request_id":id,"revision":1}));
    }

    fn expected_settings_fault(name: &str) -> PipeBrokerFault {
        match name {
            "conflict" => PipeBrokerFault::Conflict,
            "uncertain" => PipeBrokerFault::Uncertain,
            other => panic!("unexpected settings-vector fault: {other}"),
        }
    }

    #[test]
    fn sqlite_settings_provider_matches_shared_vector_across_reopen() {
        let vector: Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/private-settings-provider-v1.json"
        ))
        .unwrap();
        assert_eq!(vector["vector_version"], 1);
        let app_id = vector["scope"]["app_id"].as_str().unwrap();
        let namespace = vector["scope"]["namespace"].as_str().unwrap();
        let app_instance = vector["scope"]["app_instance"].as_str().unwrap();
        let other_app = vector["scope"]["other_app_id"].as_str().unwrap();
        let other_namespace = vector["scope"]["other_namespace"].as_str().unwrap();
        let other_instance = vector["scope"]["other_app_instance"].as_str().unwrap();
        let key = vector["key"].as_str().unwrap();
        let primary_request_id = vector["put"]["request_id"].as_str().unwrap();
        let database = TestDatabase::new();
        let make_session = |instance: &str, app: &str, ns: &str| {
            let mut authorized = session(instance, true);
            let scope = authorized.context.settings.as_mut().unwrap();
            scope.app_id = app.to_owned();
            scope.namespace = ns.to_owned();
            scope.limits = ManifestSettingsLimits {
                max_value_bytes: vector["limits"]["max_value_bytes"].as_u64().unwrap() as usize,
                max_total_bytes: vector["limits"]["max_total_bytes"]
                    .as_u64()
                    .map(|n| n as usize),
            };
            authorized
        };
        let primary = make_session(app_instance, app_id, namespace);
        let put_payload = json!({
            "key":key,
            "value":vector["put"]["value"],
            "expected_revision":vector["put"]["expected_revision"]
        });
        let mut backend = SqlitePrivateSettingsBackend::open(database.path()).unwrap();
        let committed =
            dispatch_private_settings(&primary, primary_request_id, 6, &put_payload, &mut backend)
                .unwrap();
        assert_eq!(committed["request_id"], primary_request_id);
        assert_eq!(committed["revision"], vector["put"]["revision"]);
        drop(backend);

        let mut backend = SqlitePrivateSettingsBackend::open(database.path()).unwrap();
        assert_eq!(
            dispatch_private_settings(&primary, primary_request_id, 6, &put_payload, &mut backend)
                .unwrap(),
            committed
        );
        assert_eq!(
            dispatch_private_settings(
                &primary,
                primary_request_id,
                6,
                &json!({
                    "key":key,
                    "value":vector["changed_body"]["value"],
                    "expected_revision":vector["changed_body"]["expected_revision"]
                }),
                &mut backend,
            ),
            Err(expected_settings_fault(
                vector["changed_body"]["error"].as_str().unwrap(),
            ))
        );
        assert_eq!(
            dispatch_private_settings(
                &primary,
                vector["stale_cas"]["request_id"].as_str().unwrap(),
                6,
                &json!({
                    "key":key,
                    "value":vector["stale_cas"]["value"],
                    "expected_revision":vector["stale_cas"]["expected_revision"]
                }),
                &mut backend,
            ),
            Err(expected_settings_fault(
                vector["stale_cas"]["error"].as_str().unwrap(),
            ))
        );
        for (isolated, operation) in [
            (
                make_session(other_instance, other_app, namespace),
                &vector["isolated_app_put"],
            ),
            (
                make_session(app_instance, app_id, other_namespace),
                &vector["isolated_namespace_put"],
            ),
        ] {
            let receipt = dispatch_private_settings(
                &isolated,
                operation["request_id"].as_str().unwrap(),
                6,
                &json!({"key":key,"value":operation["value"],"expected_revision":0}),
                &mut backend,
            )
            .unwrap();
            assert_eq!(receipt["revision"], 1);
            assert_eq!(
                dispatch_private_settings(
                    &isolated,
                    &request_id('f'),
                    5,
                    &json!({"key":key}),
                    &mut backend
                )
                .unwrap()["value"],
                operation["value"]
            );
        }
        assert_eq!(
            dispatch_private_settings(
                &primary,
                &request_id('e'),
                5,
                &json!({"key":key}),
                &mut backend
            )
            .unwrap(),
            json!({
                "revision":vector["expected"]["revision"],
                "value":vector["expected"]["primary_value"]
            })
        );
        let changed_instance = make_session(other_instance, app_id, namespace);
        assert_eq!(primary.context.app_instance, app_instance);
        assert_eq!(changed_instance.context.app_instance, other_instance);
        assert_eq!(
            dispatch_private_settings(
                &changed_instance,
                primary_request_id,
                6,
                &put_payload,
                &mut backend
            ),
            Err(expected_settings_fault(
                vector["expected"]["changed_instance_error"]
                    .as_str()
                    .unwrap(),
            ))
        );
        assert_eq!(
            dispatch_private_settings(
                &primary,
                &request_id('f'),
                5,
                &json!({"key":key}),
                &mut backend
            )
            .unwrap()["value"],
            vector["expected"]["primary_value"]
        );
    }

    #[test]
    fn sqlite_settings_receipt_capacity_preserves_replay_and_rejects_new_put_after_reopen() {
        let database = TestDatabase::new();
        let authorized = session("app-instance-settings-receipt-cap", true);
        let scope = authorized.context.settings.as_ref().unwrap();
        let first_request = format!("{:064x}", 1);
        let first_payload = json!({
            "key":"theme",
            "value":"dark",
            "expected_revision":0
        });
        let committed = {
            let mut backend = SqlitePrivateSettingsBackend::open(database.path()).unwrap();
            let committed = dispatch_private_settings(
                &authorized,
                &first_request,
                6,
                &first_payload,
                &mut backend,
            )
            .unwrap();
            assert_eq!(committed, json!({"request_id":first_request,"revision":1}));

            {
                let transaction = backend
                    .connection
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .unwrap();
                for index in 0..(SETTINGS_SQLITE_MAX_RECEIPTS as usize - 1) {
                    let request_id = format!("f{:063x}", index);
                    transaction
                        .execute(
                            "INSERT INTO private_settings_receipts( \
                               app_id,namespace,request_id,app_instance,key,value_json,expected_revision,revision \
                             ) VALUES(?1,?2,?3,?4,'fixture','null',0,1)",
                            params![
                                scope.app_id,
                                scope.namespace,
                                request_id,
                                authorized.context.app_instance
                            ],
                        )
                        .unwrap();
                }
                transaction.commit().unwrap();
            }

            let receipt_count: i64 = backend
                .connection
                .query_row(
                    "SELECT count(*) FROM private_settings_receipts",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(receipt_count, SETTINGS_SQLITE_MAX_RECEIPTS);
            committed
        };

        let read_state = |backend: &SqlitePrivateSettingsBackend| {
            let setting = backend
                .connection
                .query_row(
                    "SELECT revision,value_json FROM private_settings \
                     WHERE app_id=?1 AND namespace=?2 AND key='theme'",
                    params![scope.app_id, scope.namespace],
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
                )
                .unwrap();
            let receipt_count: i64 = backend
                .connection
                .query_row(
                    "SELECT count(*) FROM private_settings_receipts",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            (setting, receipt_count)
        };

        let mut reopened = SqlitePrivateSettingsBackend::open(database.path()).unwrap();
        let full_state = read_state(&reopened);
        assert_eq!(full_state.0, (1, "\"dark\"".to_owned()));
        assert_eq!(full_state.1, SETTINGS_SQLITE_MAX_RECEIPTS);
        assert_eq!(
            dispatch_private_settings(
                &authorized,
                &first_request,
                6,
                &first_payload,
                &mut reopened,
            )
            .unwrap(),
            committed,
            "an exact retry must resolve before receipt-cap rejection"
        );
        assert_eq!(
            dispatch_private_settings(
                &authorized,
                &format!("{:064x}", 2),
                6,
                &json!({
                    "key":"theme",
                    "value":"light",
                    "expected_revision":1
                }),
                &mut reopened,
            ),
            Err(PipeBrokerFault::ResourceExhausted)
        );
        assert_eq!(read_state(&reopened), full_state);
    }

    #[test]
    fn sqlite_settings_backend_pins_database_path_until_drop() {
        let database = TestDatabase::new();
        let directory = database.path().parent().unwrap().to_path_buf();
        let moved = directory.with_extension("moved");
        let backend = SqlitePrivateSettingsBackend::open(database.path()).unwrap();
        assert!(database.path().is_file());
        assert!(fs::rename(&directory, &moved).is_err());
        drop(backend);
        fs::rename(&directory, &moved).unwrap();
        fs::rename(&moved, &directory).unwrap();
    }

    #[test]
    fn sqlite_path_lease_pins_ancestor_and_leaf_and_allows_wal_open() {
        let directory = TestDirectory::new();
        let database = directory.path().join("pinned.sqlite");
        let renamed_database = directory.path().join("replaced.sqlite");
        let renamed_directory = directory.path().with_extension("moved");
        let (lease, existed) = pin_sqlite_database_path(&database, true).unwrap();
        assert!(!existed);

        // The lease pins every path component as well as the newly created
        // leaf. Both replacement attempts must fail before SQLite opens.
        assert!(fs::rename(&database, &renamed_database).is_err());
        assert!(fs::rename(directory.path(), &renamed_directory).is_err());
        assert!(database.is_file());
        assert!(!renamed_database.exists());
        assert!(!renamed_directory.exists());

        // SQLite's normal Win32 name-based open remains compatible with the
        // read/write sharing held by the lease, including WAL sidecars.
        let connection = Connection::open(&database).unwrap();
        connection
            .execute_batch(
                "PRAGMA journal_mode=WAL; CREATE TABLE pinned(value INTEGER); \
                 INSERT INTO pinned(value) VALUES(1);",
            )
            .unwrap();
        assert!(PathBuf::from(format!("{}-wal", database.display())).exists());
        assert!(fs::rename(&database, &renamed_database).is_err());
        assert!(fs::rename(directory.path(), &renamed_directory).is_err());

        drop(connection);
        drop(lease);
        fs::rename(&database, &renamed_database).unwrap();
        assert!(renamed_database.is_file());
    }

    fn write_path_identity_fixture(path: &Path, marker: &str) {
        fs::write(path, marker).unwrap();
    }

    fn assert_path_identity_fixture(path: &Path, marker: &str) {
        assert_eq!(fs::read_to_string(path).unwrap(), marker);
    }

    #[test]
    fn sqlite_preflight_rejects_wal_replacement_and_preserves_original_for_recovery() {
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };

        let directory = TestDirectory::new();
        let database = directory.path().join("wal-preflight-race.sqlite");
        let wal = PathBuf::from(format!("{}-wal", database.display()));
        let moved_wal = PathBuf::from(format!("{}-original", wal.display()));
        let replacement_wal = PathBuf::from(format!("{}-injected", wal.display()));
        let baseline_database = directory.path().join("wal-preflight-baseline.sqlite");
        {
            let connection = Connection::open(&database).unwrap();
            connection
                .execute_batch("CREATE TABLE wal_preflight(value TEXT);")
                .unwrap();
        }
        let connection = Connection::open(&database).unwrap();
        connection
            .execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")
            .unwrap();
        assert_eq!(
            connection
                .query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
                .unwrap(),
            "wal"
        );
        // Preserve a valid WAL-mode main database before adding the row that
        // will exist only in the captured WAL frames.
        fs::copy(&database, &baseline_database).unwrap();
        connection
            .execute("INSERT INTO wal_preflight(value) VALUES('recoverable')", [])
            .unwrap();
        let original_bytes = fs::read(&wal).expect("SQLite must have a populated WAL");
        assert!(!original_bytes.is_empty());
        drop(connection);
        // Closing the last SQLite connection normally checkpoints its WAL.
        // Restore the captured database/WAL pair to model a valid uncheckpointed
        // WAL left by interruption, so the deterministic race can run without
        // SQLite itself holding the sidecar open.
        fs::copy(&baseline_database, &database).unwrap();
        fs::write(&wal, &original_bytes).unwrap();
        let sharing = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let original_identity = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(sharing)
            .open(&wal)
            .unwrap();

        let result = pin_sqlite_database_path_with_hook(&database, false, || {
            fs::rename(&wal, &moved_wal).expect("preflight WAL handle permits replacement");
            fs::write(&wal, b"test-owned replacement WAL").unwrap();
        });
        assert!(matches!(result, Err(PrivateSettingsBackendError::Denied)));
        assert_eq!(fs::read(&moved_wal).unwrap(), original_bytes);
        let moved_identity = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(sharing)
            .open(&moved_wal)
            .unwrap();
        assert!(same_windows_file_object(
            &original_identity,
            &moved_identity
        ));

        fs::rename(&wal, &replacement_wal).unwrap();
        fs::rename(&moved_wal, &wal).unwrap();
        assert_eq!(fs::read(&wal).unwrap(), original_bytes);

        let (lease, existed) = pin_sqlite_database_path(&database, false).unwrap();
        assert!(existed);
        let reopened = Connection::open(&database).unwrap();
        assert_eq!(
            reopened
                .query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
        assert_eq!(
            reopened
                .query_row("SELECT value FROM wal_preflight", [], |row| row
                    .get::<_, String>(0))
                .unwrap(),
            "recoverable"
        );
        drop(reopened);
        drop(lease);
        assert_eq!(
            fs::read(&replacement_wal).unwrap(),
            b"test-owned replacement WAL"
        );
        fs::remove_file(replacement_wal).unwrap();
        fs::remove_file(baseline_database).unwrap();
    }

    #[test]
    fn sqlite_preflight_rejects_shm_appearing_after_absent_snapshot() {
        let directory = TestDirectory::new();
        let database = directory.path().join("shm-preflight-race.sqlite");
        {
            let connection = Connection::open(&database).unwrap();
            connection
                .execute_batch(
                    "CREATE TABLE shm_preflight(value TEXT); \
                     INSERT INTO shm_preflight(value) VALUES('preserved');",
                )
                .unwrap();
        }
        let shm = PathBuf::from(format!("{}-shm", database.display()));
        assert!(
            !shm.exists(),
            "closed SQLite connection should leave no SHM"
        );
        let injected_shm = PathBuf::from(format!("{}-injected", shm.display()));
        let result = pin_sqlite_database_path_with_hook(&database, false, || {
            fs::write(&shm, b"test-owned injected SHM").unwrap();
        });
        assert!(matches!(result, Err(PrivateSettingsBackendError::Denied)));
        assert_eq!(fs::read(&shm).unwrap(), b"test-owned injected SHM");
        fs::rename(&shm, &injected_shm).unwrap();

        let (lease, existed) = pin_sqlite_database_path(&database, false).unwrap();
        assert!(existed);
        let reopened = Connection::open(&database).unwrap();
        assert_eq!(
            reopened
                .query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
        assert_eq!(
            reopened
                .query_row("SELECT value FROM shm_preflight", [], |row| row
                    .get::<_, String>(0))
                .unwrap(),
            "preserved"
        );
        drop(reopened);
        drop(lease);
        assert_eq!(fs::read(&injected_shm).unwrap(), b"test-owned injected SHM");
        fs::remove_file(injected_shm).unwrap();
    }

    #[test]
    fn sqlite_preflight_rejects_trusted_database_leaf_replacement() {
        let fixture = TestDirectory::new();
        let state = fixture.path().join("state");
        let replacement = fixture.path().join("replacement");
        let original_moved = fixture.path().join("settings-original.sqlite");
        fs::create_dir(&state).unwrap();
        fs::create_dir(&replacement).unwrap();
        secure_test_directory(&state);
        secure_test_directory(&replacement);

        let database = state.join("settings.sqlite");
        let replacement_database = replacement.join("settings.sqlite");
        write_path_identity_fixture(&database, "original-state");
        write_path_identity_fixture(&replacement_database, "replacement-state");

        let result = pin_sqlite_database_path_with_hook(&database, false, || {
            // The preflight leaf handle shares FILE_SHARE_DELETE, so a
            // trusted writer can replace the checked database leaf before
            // the no-delete-sharing lease is acquired. Windows disallows a
            // parent-directory rename while a descendant is open, even when
            // the descendant handle allows delete sharing.
            fs::rename(&database, &original_moved)
                .expect("preflight handle must allow deterministic leaf rename");
            fs::rename(&replacement_database, &database)
                .expect("trusted replacement database must become current");
        });
        assert!(matches!(result, Err(PrivateSettingsBackendError::Denied)));
        assert_path_identity_fixture(&original_moved, "original-state");
        assert_path_identity_fixture(&database, "replacement-state");

        // Restore the original database path, then prove the successful lease
        // path still blocks renames until its no-delete-sharing handles drop.
        fs::rename(&database, &replacement_database).unwrap();
        fs::rename(&original_moved, &database).unwrap();
        let (lease, existed) = pin_sqlite_database_path(&database, false).unwrap();
        assert!(existed);
        let denied_rename = fixture.path().join("state-held");
        assert!(fs::rename(&state, &denied_rename).is_err());
        assert!(!denied_rename.exists());
        drop(lease);
        fs::rename(&state, &denied_rename).unwrap();
        fs::rename(&denied_rename, &state).unwrap();
        assert_path_identity_fixture(&database, "original-state");
        assert_path_identity_fixture(&replacement_database, "replacement-state");
    }

    #[test]
    fn sqlite_preflight_rejects_leaf_appearing_after_absent_snapshot() {
        let fixture = TestDirectory::new();
        let database = fixture.path().join("appearing.sqlite");
        let result = pin_sqlite_database_path_with_hook(&database, true, || {
            write_path_identity_fixture(&database, "appeared-after-snapshot");
        });
        assert!(matches!(result, Err(PrivateSettingsBackendError::Denied)));
        assert_path_identity_fixture(&database, "appeared-after-snapshot");

        let normal_database = fixture.path().join("fresh.sqlite");
        let (lease, existed) = pin_sqlite_database_path(&normal_database, true).unwrap();
        assert!(
            !existed,
            "a leaf absent at preflight is created by the lease"
        );
        assert!(normal_database.is_file());
        let connection = Connection::open(&normal_database).unwrap();
        connection
            .execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE created_by_lease(value TEXT);")
            .unwrap();
        drop(connection);
        drop(lease);
        let reopened = Connection::open(&normal_database).unwrap();
        assert_eq!(
            reopened
                .query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
    }

    #[test]
    fn sqlite_preflight_does_not_recreate_leaf_removed_after_snapshot() {
        let fixture = TestDirectory::new();
        let database = fixture.path().join("removed.sqlite");
        let moved = fixture.path().join("removed-original.sqlite");
        write_path_identity_fixture(&database, "preserve-existing");
        let result = pin_sqlite_database_path_with_hook(&database, true, || {
            fs::rename(&database, &moved)
                .expect("preflight handles allow rename before lease acquisition");
        });
        assert!(matches!(result, Err(PrivateSettingsBackendError::Denied)));
        assert!(
            !database.exists(),
            "a mismatched leaf must not be recreated"
        );
        assert_path_identity_fixture(&moved, "preserve-existing");
    }

    #[test]
    fn sqlite_path_lease_pins_wal_and_shm_before_open_and_until_drop() {
        let directory = TestDirectory::new();
        let database = directory.path().join("sidecar-pinned.sqlite");
        let (lease, existed) = pin_sqlite_database_path(&database, true).unwrap();
        assert!(!existed);

        let sidecars = ["-wal", "-shm"].map(|suffix| {
            let mut path = database.as_os_str().to_os_string();
            path.push(suffix);
            PathBuf::from(path)
        });
        let moved_path = |sidecar: &Path| {
            let mut moved = sidecar.as_os_str().to_os_string();
            moved.push(".moved");
            PathBuf::from(moved)
        };
        for (index, sidecar) in sidecars.iter().enumerate() {
            assert!(sidecar.is_file());
            let pinned = &lease._sidecar_handles[index];
            let observer = OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(
                    windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ
                        | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE
                        | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE,
                )
                .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT)
                .open(sidecar)
                .expect("same-object sidecar observer should be admitted");
            assert!(same_windows_file_object(pinned, &observer));
            drop(observer);
            let moved = moved_path(sidecar);
            assert!(fs::rename(sidecar, &moved).is_err());
            assert!(!moved.exists());
            assert!(OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(sidecar)
                .is_err());
        }

        let connection = Connection::open(&database).unwrap();
        connection
            .execute_batch(
                "PRAGMA journal_mode=WAL; CREATE TABLE sidecar_guard(value TEXT); \
                 INSERT INTO sidecar_guard(value) VALUES('preserved');",
            )
            .unwrap();
        for sidecar in &sidecars {
            let moved = moved_path(sidecar);
            assert!(fs::rename(sidecar, &moved).is_err());
            assert!(!moved.exists());
        }
        drop(connection);
        for sidecar in &sidecars {
            assert!(fs::rename(sidecar, moved_path(sidecar)).is_err());
        }

        drop(lease);
        for sidecar in &sidecars {
            if sidecar.exists() {
                fs::rename(sidecar, moved_path(sidecar)).unwrap();
            }
        }
        for sidecar in &sidecars {
            let moved = moved_path(sidecar);
            if moved.exists() {
                fs::remove_file(moved).unwrap();
            }
        }

        let (reopened_lease, reopened_existed) =
            pin_sqlite_database_path(&database, false).unwrap();
        assert!(reopened_existed);
        let reopened = Connection::open(&database).unwrap();
        assert_eq!(
            reopened
                .query_row("SELECT value FROM sidecar_guard", [], |row| row
                    .get::<_, String>(0))
                .unwrap(),
            "preserved"
        );
        drop(reopened);
        drop(reopened_lease);
    }

    #[test]
    fn sqlite_sidecar_identity_survives_concurrent_replacement_and_reopen() {
        let directory = TestDirectory::new();
        let database = directory.path().join("sidecar-identity-race.sqlite");
        let (lease, existed) = pin_sqlite_database_path(&database, true).unwrap();
        assert!(!existed);
        assert_eq!(lease._sidecar_handles.len(), 2);

        let sidecars = ["-wal", "-shm"].map(|suffix| {
            let mut path = database.as_os_str().to_os_string();
            path.push(suffix);
            PathBuf::from(path)
        });
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker_sidecars = sidecars.clone();
        let (started_tx, started_rx) = mpsc::sync_channel(1);
        let replacer = thread::spawn(move || {
            let moved = worker_sidecars
                .iter()
                .map(|sidecar| {
                    let mut moved = sidecar.as_os_str().to_os_string();
                    moved.push(".racing-replacement");
                    PathBuf::from(moved)
                })
                .collect::<Vec<_>>();
            let mut attempts = 0_usize;
            let mut replacements = 0_usize;
            while !worker_stop.load(Ordering::Acquire) {
                attempts += 1;
                for (sidecar, moved_path) in worker_sidecars.iter().zip(&moved) {
                    if fs::rename(sidecar, moved_path).is_ok() {
                        replacements += 1;
                        let restored = fs::rename(moved_path, sidecar);
                        if restored.is_err() {
                            return (attempts, replacements, false);
                        }
                    }
                }
                if attempts == 1 {
                    let _ = started_tx.send(());
                }
                thread::sleep(Duration::from_millis(1));
            }
            (attempts, replacements, true)
        });
        started_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("sidecar replacement racer did not start");

        let connection_result: rusqlite::Result<Connection> = (|| {
            let connection = Connection::open(&database)?;
            connection.execute_batch(
                "PRAGMA journal_mode=WAL; CREATE TABLE sidecar_identity(value TEXT); \
                 INSERT INTO sidecar_identity(value) VALUES('preserved');",
            )?;
            rusqlite::Result::Ok(connection)
        })();
        stop.store(true, Ordering::Release);
        let (attempts, replacements, restored) = replacer.join().unwrap();
        let connection = connection_result.unwrap();
        assert!(attempts > 0, "replacement racer made no attempts");
        assert_eq!(replacements, 0, "a sidecar was replaced during SQLite open");
        assert!(
            restored,
            "sidecar replacement racer could not restore its fixture"
        );

        for (sidecar, pinned_handle) in sidecars.iter().zip(&lease._sidecar_handles) {
            let path_handle = OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(
                    windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ
                        | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE,
                )
                .open(sidecar)
                .unwrap();
            assert!(
                same_windows_file_object(pinned_handle, &path_handle),
                "SQLite sidecar path resolved to a different file object: {}",
                sidecar.display()
            );
        }
        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        drop(connection);
        drop(lease);

        let (reopened_lease, reopened_existed) =
            pin_sqlite_database_path(&database, false).unwrap();
        assert!(reopened_existed);
        let reopened = Connection::open(&database).unwrap();
        assert_eq!(
            reopened
                .query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
        assert_eq!(
            reopened
                .query_row("SELECT value FROM sidecar_identity", [], |row| row
                    .get::<_, String>(0))
                .unwrap(),
            "preserved"
        );
        drop(reopened);
        drop(reopened_lease);
    }

    #[test]
    fn sqlite_pre_acquisition_unsafe_wal_replacement_fails_closed_and_preserves_original() {
        let directory = TestDirectory::new();
        let fixture_database = directory.path().join("pre-acquire-fixture.sqlite");
        let database = directory.path().join("pre-acquire-target.sqlite");
        {
            let fixture = Connection::open(&fixture_database).unwrap();
            fixture
                .execute_batch(
                    "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; \
                     CREATE TABLE sidecar_recovery(value TEXT);",
                )
                .unwrap();
            fixture
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
        }
        fs::copy(&fixture_database, &database).unwrap();

        // Produce a committed WAL against the exact database image copied
        // above. Copying the WAL preserves a real pending commit for recovery
        // while leaving the target WAL unopened before the injected cut.
        let fixture = Connection::open(&fixture_database).unwrap();
        fixture
            .execute_batch(
                "PRAGMA wal_autocheckpoint=0; \
                 INSERT INTO sidecar_recovery(value) VALUES('recoverable');",
            )
            .unwrap();
        let fixture_wal = PathBuf::from(format!("{}-wal", fixture_database.display()));
        let wal = PathBuf::from(format!("{}-wal", database.display()));
        let parked_wal = PathBuf::from(format!("{}-wal.parked", database.display()));
        let committed_wal = fs::read(&fixture_wal).unwrap();
        assert!(!committed_wal.is_empty(), "expected committed fixture WAL");
        fs::copy(&fixture_wal, &wal).unwrap();
        assert_eq!(fs::read(&wal).unwrap(), committed_wal);

        // The hook runs after database path validation and before the first
        // WAL/SHM identity handle is opened. Replace the WAL with an unsafe
        // directory to verify this pre-acquisition case fails closed.
        let result = snapshot_settings_database_path_with_hook(&database, false, || {
            assert_eq!(fs::read(&wal).unwrap(), committed_wal);
            fs::rename(&wal, &parked_wal).unwrap();
            fs::create_dir(&wal).unwrap();
        });
        assert!(matches!(
            result,
            Err(PrivateSettingsBackendError::Denied)
                | Err(PrivateSettingsBackendError::CorruptState)
        ));
        assert!(
            wal.is_dir(),
            "the unsafe replacement was unexpectedly removed"
        );
        assert_eq!(fs::read(&parked_wal).unwrap(), committed_wal);

        fs::remove_dir(&wal).unwrap();
        fs::rename(&parked_wal, &wal).unwrap();
        let (lease, existed) = pin_sqlite_database_path(&database, false).unwrap();
        assert!(existed);
        let reopened = Connection::open(&database).unwrap();
        assert_eq!(
            reopened
                .query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
        assert_eq!(
            reopened
                .query_row("SELECT value FROM sidecar_recovery", [], |row| {
                    row.get::<_, String>(0)
                })
                .unwrap(),
            "recoverable"
        );
        drop(reopened);
        drop(lease);
        drop(fixture);
    }

    #[test]
    fn sqlite_failed_second_sidecar_acquisition_preserves_wal_for_reopen() {
        let directory = TestDirectory::new();
        let database = directory.path().join("sidecar-failed-acquisition.sqlite");
        let (lease, existed) = pin_sqlite_database_path(&database, true).unwrap();
        assert!(!existed);

        let connection = Connection::open(&database).unwrap();
        connection
            .execute_batch(
                "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; \
                 CREATE TABLE sidecar_recovery(value TEXT); \
                 INSERT INTO sidecar_recovery(value) VALUES('recoverable');",
            )
            .unwrap();
        let wal = PathBuf::from(format!("{}-wal", database.display()));
        let shm = PathBuf::from(format!("{}-shm", database.display()));
        let before = fs::read(&wal).unwrap();
        assert!(
            !before.is_empty(),
            "expected a populated WAL before acquisition"
        );
        assert!(shm.is_file());
        let sharing = windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ
            | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
        let wal_identity = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(sharing)
            .open(&wal)
            .unwrap();
        let shm_identity = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(sharing)
            .open(&shm)
            .unwrap();

        // Inject failure after the WAL handle is acquired but before the SHM
        // name is opened. Production follows the same cleanup path: dropping
        // the local handle vector, without deleting either sidecar by name.
        let preflight = snapshot_settings_database_path(&database, false).unwrap();
        assert!(matches!(
            pin_sqlite_database_sidecars_with_failure_after(&database, &preflight.sidecars, 1),
            Err(PrivateSettingsBackendError::Denied)
        ));
        assert_eq!(fs::read(&wal).unwrap(), before);
        assert!(wal.is_file());
        assert!(shm.is_file());
        let wal_after = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(sharing)
            .open(&wal)
            .unwrap();
        let shm_after = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(sharing)
            .open(&shm)
            .unwrap();
        assert!(same_windows_file_object(&wal_identity, &wal_after));
        assert!(same_windows_file_object(&shm_identity, &shm_after));

        drop(connection);
        drop(lease);
        let (reopened_lease, reopened_existed) =
            pin_sqlite_database_path(&database, false).unwrap();
        assert!(reopened_existed);
        let reopened = Connection::open(&database).unwrap();
        assert_eq!(
            reopened
                .query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
        assert_eq!(
            reopened
                .query_row("SELECT value FROM sidecar_recovery", [], |row| row
                    .get::<_, String>(0))
                .unwrap(),
            "recoverable"
        );
        drop(reopened);
        drop(reopened_lease);
    }

    #[test]
    fn sqlite_failed_sidecar_acquisition_removes_only_sidecars_it_created() {
        let directory = TestDirectory::new();
        let database = directory.path().join("sidecar-created-rollback.sqlite");
        {
            let connection = Connection::open(&database).unwrap();
            connection
                .execute_batch("CREATE TABLE rollback(value TEXT);")
                .unwrap();
        }
        let wal = PathBuf::from(format!("{}-wal", database.display()));
        let shm = PathBuf::from(format!("{}-shm", database.display()));
        assert!(!wal.exists());
        assert!(!shm.exists());

        // The injected cut occurs after creating and pinning WAL but before
        // attempting SHM. Failed acquisition must remove the exact WAL object
        // through its retained handle and leave the absent SHM absent.
        assert!(matches!(
            pin_sqlite_database_sidecars_with_failure_after(&database, &[None, None], 1),
            Err(PrivateSettingsBackendError::Denied)
        ));
        assert!(
            !wal.exists(),
            "new WAL sidecar from failed acquisition was not rolled back"
        );
        assert!(!shm.exists());

        let reopened = Connection::open(&database).unwrap();
        assert_eq!(
            reopened
                .query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
    }

    #[test]
    fn sqlite_shm_sharing_violation_preserves_wal_for_reopen() {
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

        let directory = TestDirectory::new();
        let fixture_database = directory.path().join("sidecar-sharing-fixture.sqlite");
        let database = directory.path().join("sidecar-sharing-target.sqlite");
        {
            let fixture = Connection::open(&fixture_database).unwrap();
            fixture
                .execute_batch(
                    "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; \
                     CREATE TABLE sidecar_recovery(value TEXT);",
                )
                .unwrap();
            fixture
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
        }
        fs::copy(&fixture_database, &database).unwrap();

        // Make a valid committed WAL against the database image copied above,
        // and keep SQLite's writer open so its commit is not checkpointed.
        let fixture = Connection::open(&fixture_database).unwrap();
        fixture
            .execute_batch(
                "PRAGMA wal_autocheckpoint=0; \
                 INSERT INTO sidecar_recovery(value) VALUES('recoverable');",
            )
            .unwrap();
        let fixture_wal = PathBuf::from(format!("{}-wal", fixture_database.display()));
        let wal = PathBuf::from(format!("{}-wal", database.display()));
        let shm = PathBuf::from(format!("{}-shm", database.display()));
        let wal_before = fs::read(&fixture_wal).unwrap();
        assert!(
            !wal_before.is_empty(),
            "expected committed fixture WAL bytes"
        );
        fs::copy(&fixture_wal, &wal).unwrap();
        assert_eq!(fs::read(&wal).unwrap(), wal_before);

        let sharing = FILE_SHARE_READ | FILE_SHARE_WRITE;
        let wal_identity = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(sharing)
            .open(&wal)
            .unwrap();
        // Create the known test-owned empty SHM file, then retain a read-only
        // handle that deliberately omits FILE_SHARE_WRITE. The provider's
        // read/write open must receive ERROR_SHARING_VIOLATION.
        drop(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .share_mode(sharing)
                .open(&shm)
                .unwrap(),
        );
        let shm_blocker = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&shm)
            .unwrap();
        let shm_identity = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&shm)
            .unwrap();
        assert!(same_windows_file_object(&shm_blocker, &shm_identity));

        assert!(matches!(
            SqlitePrivateSettingsBackend::open(&database),
            Err(PrivateSettingsBackendError::Denied)
        ));
        let sharing_probe = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(sharing)
            .open(&shm)
            .unwrap_err();
        assert_eq!(
            sharing_probe.raw_os_error(),
            Some(32),
            "the SHM blocker should produce ERROR_SHARING_VIOLATION"
        );
        assert_eq!(fs::read(&wal).unwrap(), wal_before);
        let wal_after = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(sharing)
            .open(&wal)
            .unwrap();
        let shm_after = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&shm)
            .unwrap();
        assert!(same_windows_file_object(&wal_identity, &wal_after));
        assert!(same_windows_file_object(&shm_blocker, &shm_after));

        drop(shm_after);
        drop(shm_identity);
        drop(shm_blocker);
        drop(wal_after);
        drop(wal_identity);
        drop(fixture);

        let (lease, existed) = pin_sqlite_database_path(&database, false).unwrap();
        assert!(existed);
        let reopened = Connection::open(&database).unwrap();
        assert_eq!(
            reopened
                .query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
        assert_eq!(
            reopened
                .query_row("SELECT value FROM sidecar_recovery", [], |row| row
                    .get::<_, String>(0))
                .unwrap(),
            "recoverable"
        );
        drop(reopened);
        drop(lease);
    }

    #[test]
    fn sqlite_put_uses_compare_and_swap() {
        let database = TestDatabase::new();
        let authorized = session("app-instance-sqlite", true);
        let mut backend = SqlitePrivateSettingsBackend::open(database.path()).unwrap();
        dispatch_private_settings(
            &authorized,
            &request_id('a'),
            6,
            &payload("dark", 0),
            &mut backend,
        )
        .unwrap();
        let conflict = dispatch_private_settings(
            &authorized,
            &request_id('b'),
            6,
            &payload("light", 0),
            &mut backend,
        );
        assert_eq!(conflict, Err(PipeBrokerFault::Conflict));
        let current = dispatch_private_settings(
            &authorized,
            &request_id('c'),
            5,
            &json!({"key":"theme"}),
            &mut backend,
        )
        .unwrap();
        assert_eq!(current, json!({"revision":1,"value":"dark"}));
    }

    #[test]
    fn sqlite_lost_reply_reopens_and_replays_exact_receipt() {
        let database = TestDatabase::new();
        let authorized = session("app-instance-sqlite", true);
        let id = request_id('a');
        {
            let mut backend = SqlitePrivateSettingsBackend::open(database.path()).unwrap();
            let mut lose_reply = LoseReplyOnce {
                backend: &mut backend,
                lose_next: true,
            };
            let first = dispatch_private_settings(
                &authorized,
                &id,
                6,
                &payload("dark", 0),
                &mut lose_reply,
            );
            assert_eq!(first, Err(PipeBrokerFault::Uncertain));
        }
        let mut reopened = SqlitePrivateSettingsBackend::open(database.path()).unwrap();
        let receipt =
            dispatch_private_settings(&authorized, &id, 6, &payload("dark", 0), &mut reopened)
                .unwrap();
        assert_eq!(receipt, json!({"request_id":id,"revision":1}));
        let value = dispatch_private_settings(
            &authorized,
            &request_id('b'),
            5,
            &json!({"key":"theme"}),
            &mut reopened,
        )
        .unwrap();
        assert_eq!(value, json!({"revision":1,"value":"dark"}));
    }

    #[test]
    fn sqlite_receipt_replay_is_denied_for_a_different_instance() {
        let database = TestDatabase::new();
        let original = session("app-instance-original", true);
        let other = session("app-instance-other", true);
        let mut backend = SqlitePrivateSettingsBackend::open(database.path()).unwrap();
        let id = request_id('a');
        let request = payload("dark", 0);
        dispatch_private_settings(&original, &id, 6, &request, &mut backend).unwrap();
        let replay = dispatch_private_settings(&other, &id, 6, &request, &mut backend);
        assert_eq!(replay, Err(PipeBrokerFault::Uncertain));
        let value = dispatch_private_settings(
            &other,
            &request_id('b'),
            5,
            &json!({"key":"theme"}),
            &mut backend,
        )
        .unwrap();
        assert_eq!(value, json!({"revision":1,"value":"dark"}));
    }

    #[test]
    fn sqlite_open_fails_closed_on_corrupt_database() {
        let database = TestDatabase::new();
        fs::write(database.path(), b"not a sqlite database").unwrap();
        assert!(matches!(
            SqlitePrivateSettingsBackend::open(database.path()),
            Err(PrivateSettingsBackendError::CorruptState)
                | Err(PrivateSettingsBackendError::BackendUnavailable)
        ));
    }

    #[test]
    fn settings_path_accepts_service_owned_directory_and_missing_database() {
        let database = TestDatabase::new();
        let validation = validate_settings_database_path(database.path(), true);
        let diagnostic = if validation.is_err() {
            settings_path_acl_diagnostic(database.path())
        } else {
            String::new()
        };
        assert_eq!(
            validation,
            Ok(()),
            "fixture path and all ancestors must satisfy service ACL policy; {diagnostic}"
        );
    }

    fn settings_path_acl_diagnostic(path: &Path) -> String {
        let service_sid = process_user_sid(unsafe { GetCurrentProcess() }).unwrap();
        let mut details = Vec::new();
        for candidate in path.ancestors() {
            let is_directory = fs::symlink_metadata(candidate)
                .map(|metadata| metadata.is_dir())
                .unwrap_or(false);
            let security = validate_windows_object_security(candidate, &service_sid, is_directory);
            details.push(format!(
                "candidate={} metadata={:?} security={security:?}\n{}",
                candidate.display(),
                fs::symlink_metadata(candidate),
                settings_object_acl_diagnostic(candidate)
            ));
        }
        details.join("\n")
    }

    fn settings_object_acl_diagnostic(path: &Path) -> String {
        let path_wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut owner = null_mut();
        let mut dacl = null_mut();
        let mut descriptor = null_mut();
        let status = unsafe {
            GetNamedSecurityInfoW(
                path_wide.as_ptr(),
                SE_FILE_OBJECT,
                windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION
                    | windows_sys::Win32::Security::DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        };
        let _descriptor = SecurityDescriptorAllocation(descriptor);
        if status != 0 || owner.is_null() || dacl.is_null() {
            return format!("security descriptor unavailable: status={status}");
        }
        let owner_sid = match copy_security_sid(owner) {
            Ok(sid) => settings_sid_diagnostic(&sid),
            Err(error) => format!("invalid owner SID: {error:?}"),
        };
        let mut information = ACL_SIZE_INFORMATION {
            AceCount: 0,
            AclBytesInUse: 0,
            AclBytesFree: 0,
        };
        if unsafe {
            GetAclInformation(
                dacl,
                (&mut information as *mut ACL_SIZE_INFORMATION).cast(),
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        } == 0
        {
            return format!("owner={owner_sid}; DACL count unavailable");
        }
        let mut ace_details = Vec::new();
        for index in 0..information.AceCount {
            let mut raw_ace = null_mut();
            if unsafe { GetAce(dacl, index, &mut raw_ace) } == 0 || raw_ace.is_null() {
                ace_details.push(format!("ACE {index}: GetAce failed"));
                continue;
            }
            let header = unsafe { &*raw_ace.cast::<windows_sys::Win32::Security::ACE_HEADER>() };
            if header.AceType == 0 {
                let ace = unsafe { &*raw_ace.cast::<ACCESS_ALLOWED_ACE>() };
                let sid = (&ace.SidStart as *const u32)
                    .cast_mut()
                    .cast::<core::ffi::c_void>();
                let sid = copy_security_sid(sid)
                    .map(|sid| settings_sid_diagnostic(&sid))
                    .unwrap_or_else(|error| format!("invalid SID: {error:?}"));
                ace_details.push(format!(
                    "ACE {index}: type={} flags={:#04x} mask={:#010x} SID={sid}",
                    header.AceType,
                    u32::from(header.AceFlags),
                    ace.Mask
                ));
            } else {
                ace_details.push(format!(
                    "ACE {index}: type={} flags={:#04x} (not an allow ACE)",
                    header.AceType,
                    u32::from(header.AceFlags)
                ));
            }
        }
        format!("owner={owner_sid}\n{}", ace_details.join("\n"))
    }

    fn settings_sid_diagnostic(sid: &[u8]) -> String {
        let mut string_sid = null_mut();
        if unsafe { ConvertSidToStringSidW(sid.as_ptr().cast_mut().cast(), &mut string_sid) } == 0 {
            return format!("bytes={sid:02x?}");
        }
        let _allocation = SecurityDescriptorAllocation(string_sid.cast());
        let length = unsafe {
            (0..MAX_SID_BYTES)
                .position(|index| *string_sid.add(index) == 0)
                .unwrap_or(0)
        };
        let value = unsafe { std::slice::from_raw_parts(string_sid, length) };
        String::from_utf16(value).unwrap_or_else(|_| format!("bytes={sid:02x?}"))
    }

    #[test]
    fn settings_acl_ignores_inherit_only_write_ace_on_parent_but_checks_child() {
        let directory = TestDirectory::new();
        let service_sid = process_user_sid(unsafe { GetCurrentProcess() }).unwrap();
        grant_creator_owner_inherit_only_write(directory.path(), true);

        let database = directory.path().join("settings.sqlite");
        let mut child = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&database)
            .unwrap_or_else(|error| {
                panic!(
                    "create child failed: {error:?}; parent ACL: {}",
                    settings_object_acl_diagnostic(directory.path())
                )
            });
        child.write_all(b"fixture").unwrap_or_else(|error| {
            panic!(
                "write child failed: {error:?}; child ACL: {}",
                settings_object_acl_diagnostic(&database)
            )
        });
        drop(child);
        grant_creator_owner_inherit_only_write(directory.path(), false);

        // CREATOR OWNER is not an active writer of the parent object. On the
        // child, Windows substitutes the actual creator SID and the ACE is
        // active; that SID is the trusted service identity for this fixture.
        assert_eq!(
            validate_windows_object_security(directory.path(), &service_sid, true),
            Ok(())
        );
        assert_eq!(
            validate_windows_object_security(&database, &service_sid, false),
            Ok(())
        );

        // A direct Everyone write grant remains rejected on the parent.
        grant_group_write(directory.path(), "WD");
        assert_eq!(
            validate_windows_object_security(directory.path(), &service_sid, true),
            Err(PrivateSettingsBackendError::Denied),
            "Everyone write access must remain denied: {}",
            settings_object_acl_diagnostic(directory.path())
        );
    }

    #[test]
    fn settings_acl_allows_new_sibling_but_rejects_existing_child_replacement() {
        let directory = TestDirectory::new();
        let existing = directory.path().join("existing-component");
        fs::create_dir(&existing).unwrap();
        let marker = existing.join("marker");
        fs::write(&marker, b"existing component").unwrap();

        // Creating a sibling does not replace or modify the existing path.
        let sibling = directory.path().join("new-sibling");
        fs::create_dir(&sibling).expect("creating a sibling directory should be permitted");
        assert!(marker.is_file(), "existing component must remain unchanged");
        assert!(is_non_destructive_child_create(FILE_ADD_SUBDIRECTORY, true));
        assert!(
            !is_non_destructive_child_create(FILE_ADD_SUBDIRECTORY | 0x0000_0040, true),
            "FILE_DELETE_CHILD would permit replacing the existing component"
        );
    }

    #[test]
    fn settings_acl_child_creation_exception_is_directory_only_and_exact() {
        assert!(is_non_destructive_child_create(FILE_ADD_SUBDIRECTORY, true));
        assert!(!is_non_destructive_child_create(
            FILE_ADD_SUBDIRECTORY,
            false
        ));
        assert!(!is_non_destructive_child_create(
            FILE_ADD_SUBDIRECTORY | 0x0000_0040,
            true
        ));
        assert!(!is_non_destructive_child_create(0x0000_0002, true));
    }

    #[test]
    fn settings_path_rejects_existing_file_symlink() {
        let target = TestDatabase::new();
        drop(SqlitePrivateSettingsBackend::open(target.path()).unwrap());
        let link = target.path().with_extension("link.sqlite");
        if !make_symbolic_link(target.path(), &link, false) {
            return;
        }
        assert_eq!(
            validate_settings_database_path(&link, false),
            Err(PrivateSettingsBackendError::Denied)
        );
        assert_eq!(
            SqlitePrivateSettingsBackend::open(&link).err(),
            Some(PrivateSettingsBackendError::Denied)
        );
        let _ = fs::remove_file(link);
    }

    #[test]
    fn settings_path_rejects_reparse_ancestor() {
        let target = TestDirectory::new();
        let link = target.path().with_extension("directory-link");
        if !make_symbolic_link(target.path(), &link, true) {
            return;
        }
        let database_path = link.join("settings.sqlite");
        assert_eq!(
            validate_settings_database_path(&database_path, true),
            Err(PrivateSettingsBackendError::Denied)
        );
        let _ = fs::remove_dir(link);
    }

    #[test]
    fn settings_path_rejects_symlinked_wal_sidecar() {
        let database = TestDatabase::new();
        drop(SqlitePrivateSettingsBackend::open(database.path()).unwrap());
        let target = database.path().with_extension("sidecar-target");
        fs::write(&target, b"not a wal file").unwrap();
        let mut wal = database.path().as_os_str().to_os_string();
        wal.push("-wal");
        let wal = PathBuf::from(wal);
        let _ = fs::remove_file(&wal);
        if !make_symbolic_link(&target, &wal, false) {
            return;
        }
        assert!(matches!(
            SqlitePrivateSettingsBackend::open(database.path()),
            Err(PrivateSettingsBackendError::Denied)
                | Err(PrivateSettingsBackendError::CorruptState)
        ));
        let _ = fs::remove_file(wal);
        let _ = fs::remove_file(target);
    }

    #[test]
    fn settings_path_rejects_directory_acl_granting_untrusted_write() {
        let directory = TestDirectory::new();
        grant_group_write(directory.path(), "WD");
        let database = directory.path().join("settings.sqlite");
        assert_eq!(
            validate_settings_database_path(&database, true),
            Err(PrivateSettingsBackendError::Denied)
        );
    }

    #[test]
    fn settings_path_rejects_builtin_users_write_ace() {
        let directory = TestDirectory::new();
        grant_group_write(directory.path(), "S-1-5-32-545");
        let acl = settings_object_acl_diagnostic(directory.path());
        if !acl.contains("SID=S-1-5-32-545") {
            eprintln!("ACL provider did not materialize BUILTIN\\Users ACE; native Windows check required");
            return;
        }
        let database = directory.path().join("settings.sqlite");
        assert_eq!(
            validate_settings_database_path(&database, true),
            Err(PrivateSettingsBackendError::Denied),
            "BUILTIN\\Users write access must be rejected: {}",
            acl
        );
    }

    #[test]
    fn settings_path_owner_policy_rejects_untrusted_owner_sid() {
        let service_sid = process_user_sid(unsafe { GetCurrentProcess() }).unwrap();
        let everyone_sid = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        let built_in_users_sid = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 33, 2, 0, 0];
        assert!(trusted_settings_owner(&service_sid, &service_sid));
        assert!(!trusted_settings_owner(&everyone_sid, &service_sid));
        assert!(!trusted_settings_owner(&built_in_users_sid, &service_sid));
        let directory = TestDirectory::new();
        assert_eq!(
            validate_windows_object_security(directory.path(), &everyone_sid, true),
            Err(PrivateSettingsBackendError::Denied)
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeFrameError {
    InvalidLength,
    InvalidJson,
    UnsupportedVersion,
    RequestIdMismatch,
    DeadlineExpired,
    ResponseTooLarge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeExchangeError {
    DeadlineExpired,
    Io(u32),
    Frame(PipeFrameError),
}

/// Host-supplied adapter to Core's canonical runtime context and request
/// types. This crate deliberately avoids a dependency on Core; production
/// code binds these associated types to `RuntimeContext` and `BrokerRequest`.
pub trait CanonicalRuntimeBridge {
    type RuntimeContext;
    type BrokerRequest;

    fn context_for(
        &mut self,
        session: &AuthorizedWindowsSession,
    ) -> Result<Self::RuntimeContext, PipeBrokerFault>;

    fn request_for(
        &mut self,
        context: &Self::RuntimeContext,
        request_id: &str,
        operation: u32,
        payload: &Value,
        deadline: Instant,
    ) -> Result<Self::BrokerRequest, PipeBrokerFault>;

    fn dispatch(
        &mut self,
        context: &Self::RuntimeContext,
        request: &Self::BrokerRequest,
        deadline: Instant,
    ) -> Result<Value, PipeBrokerFault>;
}

/// A canonical bridge that can expose an independent per-request workload
/// lifecycle provider. The listener uses this seam to keep WorkloadGet,
/// WorkloadSubmit and WorkloadStop off the bridge's serialized dispatch path.
pub trait ConcurrentCanonicalRuntimeBridge: CanonicalRuntimeBridge + Send {
    fn clone_workload_lifecycle_factory(
        &self,
    ) -> Option<Box<dyn WindowsWorkloadLifecycleProviderFactory>>;
}

fn dispatch_core_runtime_bridge<B: CanonicalRuntimeBridge>(
    bridge: &mut B,
    session: &AuthorizedWindowsSession,
    request_id: &str,
    operation: u32,
    payload: &Value,
    deadline: Instant,
) -> Result<Value, PipeBrokerFault> {
    let context = bridge.context_for(session)?;
    let request = bridge.request_for(&context, request_id, operation, payload, deadline)?;
    bridge.dispatch(&context, &request, deadline)
}

/// Fail-closed bridge used until Core installs an explicit runtime adapter.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableCanonicalRuntimeBridge;

impl CanonicalRuntimeBridge for UnavailableCanonicalRuntimeBridge {
    type RuntimeContext = ();
    type BrokerRequest = ();

    fn context_for(
        &mut self,
        _session: &AuthorizedWindowsSession,
    ) -> Result<Self::RuntimeContext, PipeBrokerFault> {
        Err(PipeBrokerFault::Unavailable)
    }

    fn request_for(
        &mut self,
        _context: &Self::RuntimeContext,
        _request_id: &str,
        _operation: u32,
        _payload: &Value,
        _deadline: Instant,
    ) -> Result<Self::BrokerRequest, PipeBrokerFault> {
        Err(PipeBrokerFault::Unavailable)
    }

    fn dispatch(
        &mut self,
        _context: &Self::RuntimeContext,
        _request: &Self::BrokerRequest,
        _deadline: Instant,
    ) -> Result<Value, PipeBrokerFault> {
        Err(PipeBrokerFault::Unavailable)
    }
}

/// Canonical named-pipe bridge that routes private settings to the authorized
/// host provider while leaving every other operation on the supplied Core
/// adapter. Settings requests use the same authenticated session and request
/// ID as the pipe frame; the payload cannot select app scope.
///
/// This composes the host boundary with Core's runtime bridge, but does not
/// make the supplied catalog authority or database path production trusted.
pub struct SettingsAwareRuntimeBridge<C, B> {
    core: C,
    settings: B,
}

impl<C, B> SettingsAwareRuntimeBridge<C, B> {
    pub fn new(core: C, settings: B) -> Self {
        Self { core, settings }
    }

    pub fn core(&self) -> &C {
        &self.core
    }

    pub fn settings(&self) -> &B {
        &self.settings
    }

    pub fn settings_mut(&mut self) -> &mut B {
        &mut self.settings
    }
}

impl<C> SettingsAwareRuntimeBridge<C, SqlitePrivateSettingsBackend> {
    /// Open the persistent Windows settings provider and compose it with the
    /// Core runtime adapter. The database path is trusted service
    /// configuration and must be protected by the service deployment.
    pub fn open_sqlite(
        core: C,
        database_path: impl AsRef<Path>,
    ) -> Result<Self, PrivateSettingsBackendError> {
        SqlitePrivateSettingsBackend::open(database_path).map(|settings| Self { core, settings })
    }
}

pub enum SettingsAwareBrokerRequest<R, C> {
    PrivateSettings {
        context: AuthorizedRequestContext<AppSessionContext>,
        request: BrokerRequest,
    },
    Core {
        context: C,
        request: R,
    },
}

impl<C, B> CanonicalRuntimeBridge for SettingsAwareRuntimeBridge<C, B>
where
    C: CanonicalRuntimeBridge,
    B: PrivateSettingsBackend,
{
    type RuntimeContext = AuthorizedWindowsSession;
    type BrokerRequest = SettingsAwareBrokerRequest<C::BrokerRequest, C::RuntimeContext>;

    fn context_for(
        &mut self,
        session: &AuthorizedWindowsSession,
    ) -> Result<Self::RuntimeContext, PipeBrokerFault> {
        session.validate().map_err(|_| PipeBrokerFault::Denied)?;
        Ok(session.clone())
    }

    fn request_for(
        &mut self,
        session: &Self::RuntimeContext,
        request_id: &str,
        operation: u32,
        payload: &Value,
        deadline: Instant,
    ) -> Result<Self::BrokerRequest, PipeBrokerFault> {
        if Instant::now() >= deadline {
            return Err(PipeBrokerFault::Unavailable);
        }
        if matches!(operation, 5 | 6) {
            let (authorized, request) =
                authorized_settings_request(session, request_id, operation, payload)?;
            return Ok(SettingsAwareBrokerRequest::PrivateSettings {
                context: authorized,
                request,
            });
        }
        let context = self.core.context_for(session)?;
        let request = self
            .core
            .request_for(&context, request_id, operation, payload, deadline)?;
        Ok(SettingsAwareBrokerRequest::Core { context, request })
    }

    fn dispatch(
        &mut self,
        _session: &Self::RuntimeContext,
        request: &Self::BrokerRequest,
        deadline: Instant,
    ) -> Result<Value, PipeBrokerFault> {
        if Instant::now() >= deadline {
            return Err(PipeBrokerFault::Unavailable);
        }
        let result = match request {
            SettingsAwareBrokerRequest::PrivateSettings { context, request } => {
                let mut handler = CoreSettingsHandler::with_session_policy(
                    WindowsSettingsProvider(&mut self.settings),
                );
                handler.handle(context, request)
            }
            SettingsAwareBrokerRequest::Core { context, request } => {
                self.core.dispatch(context, request, deadline)
            }
        }?;
        if Instant::now() >= deadline {
            return Err(PipeBrokerFault::Unavailable);
        }
        Ok(result)
    }
}

/// Fail-closed file-entry provider used until the host installs a selected
/// provider. It never falls back to another host or filesystem service.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableFileEntryReadProvider;

impl FileEntryReadProvider for UnavailableFileEntryReadProvider {
    fn lookup(&mut self, _owner: &str, _path: &str) -> Result<FileEntry, PipeBrokerFault> {
        Err(PipeBrokerFault::Unavailable)
    }

    fn feed(
        &mut self,
        _owner: &str,
        _cursor: Option<&FileEntryFeedCursor>,
        _limit: usize,
    ) -> Result<FileEntryFeedPage, PipeBrokerFault> {
        Err(PipeBrokerFault::Unavailable)
    }

    fn snapshot(
        &mut self,
        _owner: &str,
        _cursor: Option<&FileEntrySnapshotCursor>,
        _limit: usize,
    ) -> Result<FileEntrySnapshotPage, PipeBrokerFault> {
        Err(PipeBrokerFault::Unavailable)
    }
}

impl ItemStoreProvider for UnavailableFileEntryReadProvider {
    fn get(
        &mut self,
        _owner: &str,
        _item: &str,
        _revision: Option<u64>,
    ) -> Result<StoredItem, PipeBrokerFault> {
        Err(PipeBrokerFault::Unavailable)
    }

    fn put(
        &mut self,
        _owner: &str,
        _item: &str,
        _request_id: &str,
        _expected_revision: u64,
        _bytes: &[u8],
    ) -> Result<ItemPutReceipt, PipeBrokerFault> {
        Err(PipeBrokerFault::Unavailable)
    }
}

impl FileEntryMutationProvider for UnavailableFileEntryReadProvider {
    fn create(
        &mut self,
        _owner: &str,
        _request_id: &str,
        _body: &FileEntryCreateRequest,
    ) -> Result<FileEntry, PipeBrokerFault> {
        Err(PipeBrokerFault::Unavailable)
    }

    fn move_entry(
        &mut self,
        _owner: &str,
        _request_id: &str,
        _body: &FileEntryMoveRequest,
    ) -> Result<FileEntry, PipeBrokerFault> {
        Err(PipeBrokerFault::Unavailable)
    }
}

impl ItemCommittedFeedProvider for UnavailableFileEntryReadProvider {
    fn committed_feed(
        &mut self,
        _owner: &str,
        _after_sequence: u64,
        _limit: usize,
    ) -> Result<ItemCommittedFeedPage, PipeBrokerFault> {
        Err(PipeBrokerFault::Unavailable)
    }
}

const DEVELOPMENT_FILE_ENTRY_SQLITE_MAX_VALUE_BYTES: i32 = 2 * 1024 * 1024;
const WINDOWS_OZMAFS_MAX_ITEM_BYTES: usize = 1024 * 1024;
const WINDOWS_OZMAFS_MAX_STORE_BYTES: u64 = 64 * 1024 * 1024;
const WINDOWS_OZMAFS_MAX_ITEMS: u64 = 2048;
const WINDOWS_OZMAFS_MAX_REVISIONS: u64 = 8192;
const WINDOWS_OZMAFS_MAX_RECEIPTS: u64 = 4096;
const WINDOWS_OZMAFS_MAX_FILE_ENTRIES: u64 = 16_384;
const WINDOWS_OZMAFS_MAX_FILE_ENTRY_CHANGES: u64 = 65_536;
const WINDOWS_OZMAFS_MAX_FILE_ENTRY_MUTATION_RECEIPTS: u64 = 4096;

/// SQLite file-entry provider for Windows Core routes. `open` holds a lifetime
/// path lease on the host-selected private database and applies the same
/// preflight/sidecar policy as the settings database. It stores only metadata
/// and item revision bytes; callers still must select and inject it explicitly.
#[derive(Clone)]
pub struct SqliteFileEntryReadProvider {
    connection: Arc<Mutex<Connection>>,
    query_count: Arc<AtomicU64>,
    database_path: Option<Arc<std::path::PathBuf>>,
    _path_lease: Option<Arc<SqliteDatabasePathLease>>,
    logical_payload_limit: u64,
    file_entry_owner_limit: u64,
    file_entry_global_limit: u64,
    file_entry_change_owner_limit: u64,
    file_entry_change_global_limit: u64,
}

/// Historical name retained for the in-memory Windows development fixture.
pub type DevelopmentSqliteFileEntryReadProvider = SqliteFileEntryReadProvider;

enum FileEntryMutationBody<'a> {
    Create(&'a FileEntryCreateRequest),
    Move(&'a FileEntryMoveRequest),
}

impl SqliteFileEntryReadProvider {
    pub fn in_memory() -> Result<Self, PipeBrokerFault> {
        let connection = Connection::open_in_memory().map_err(|_| PipeBrokerFault::Unavailable)?;
        connection
            .busy_timeout(Duration::from_millis(250))
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        connection
            .set_limit(
                SqliteLimit::SQLITE_LIMIT_LENGTH,
                DEVELOPMENT_FILE_ENTRY_SQLITE_MAX_VALUE_BYTES,
            )
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        Self::initialize(connection, true, None, None)
    }

    /// Open a durable Windows-host-selected database. Paths come from trusted
    /// service composition, never an application request. The settings path
    /// conventions reject relative, reparse-point, and wrongly ACLed paths.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, PipeBrokerFault> {
        let path = path.as_ref();
        let (path_lease, existed) =
            pin_sqlite_database_path(path, true).map_err(|_| PipeBrokerFault::Denied)?;
        let metadata = fs::metadata(path).map_err(|_| PipeBrokerFault::Unavailable)?;
        if existed
            && (!metadata.is_file()
                || metadata.len() == 0
                || metadata.len() > SETTINGS_SQLITE_MAX_BYTES)
        {
            return Err(PipeBrokerFault::InvalidRequest);
        }
        let connection = Connection::open(path).map_err(|_| PipeBrokerFault::Unavailable)?;
        connection
            .busy_timeout(Duration::from_secs(2))
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        connection
            .set_limit(
                SqliteLimit::SQLITE_LIMIT_LENGTH,
                DEVELOPMENT_FILE_ENTRY_SQLITE_MAX_VALUE_BYTES,
            )
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        if existed {
            validate_windows_ozmafs_schema(&connection)?;
        }
        Self::initialize(
            connection,
            false,
            Some(path.to_owned()),
            Some(Arc::new(path_lease)),
        )
    }

    fn initialize(
        connection: Connection,
        read_only: bool,
        database_path: Option<std::path::PathBuf>,
        path_lease: Option<Arc<SqliteDatabasePathLease>>,
    ) -> Result<Self, PipeBrokerFault> {
        connection
            .execute_batch(
                "PRAGMA foreign_keys=ON;
                 PRAGMA trusted_schema=OFF;
                 CREATE TABLE IF NOT EXISTS revisions (
                   revision INTEGER PRIMARY KEY AUTOINCREMENT,
                   owner TEXT NOT NULL,
                   item TEXT NOT NULL,
                   digest TEXT NOT NULL,
                   payload BLOB NOT NULL,
                   UNIQUE(owner,item,revision)
                 );
                 CREATE TABLE IF NOT EXISTS heads (
                   owner TEXT NOT NULL,
                   item TEXT NOT NULL,
                   revision INTEGER NOT NULL,
                   PRIMARY KEY(owner,item),
                   FOREIGN KEY(owner,item,revision) REFERENCES revisions(owner,item,revision)
                 );
                 CREATE TABLE IF NOT EXISTS receipts (
                   owner TEXT NOT NULL,
                   request_id TEXT NOT NULL,
                   item TEXT NOT NULL,
                   expected_revision INTEGER NOT NULL,
                   digest TEXT NOT NULL,
                   payload BLOB NOT NULL,
                   payload_bytes INTEGER NOT NULL DEFAULT 0,
                   result_revision INTEGER,
                   current_revision INTEGER,
                   outcome TEXT NOT NULL DEFAULT 'committed',
                   PRIMARY KEY(owner,request_id)
                 );
                 CREATE TABLE IF NOT EXISTS file_entries (
                   entry_id INTEGER PRIMARY KEY AUTOINCREMENT,
                   owner TEXT NOT NULL,
                   path TEXT NOT NULL,
                   item TEXT NOT NULL,
                   UNIQUE(owner,path),
                   UNIQUE(owner,entry_id),
                   FOREIGN KEY(owner,item) REFERENCES heads(owner,item)
                 );
                 CREATE TABLE IF NOT EXISTS file_entry_changes (
                   owner TEXT NOT NULL,
                   sequence INTEGER NOT NULL,
                   kind TEXT NOT NULL,
                   entry_id INTEGER NOT NULL,
                   old_path TEXT,
                   path TEXT NOT NULL,
                   item TEXT NOT NULL,
                   item_revision INTEGER NOT NULL,
                   replaced_entry_id INTEGER,
                   PRIMARY KEY(owner,sequence),
                   FOREIGN KEY(owner,item,item_revision)
                     REFERENCES revisions(owner,item,revision)
                 );
                 CREATE TABLE IF NOT EXISTS file_entry_mutation_receipts (
                   owner TEXT NOT NULL,
                   request_id TEXT NOT NULL,
                   operation TEXT NOT NULL,
                   request_sha256 TEXT NOT NULL,
                   response_json TEXT NOT NULL,
                   PRIMARY KEY(owner,request_id)
                 ) WITHOUT ROWID;
                 PRAGMA journal_mode=WAL;
                 PRAGMA synchronous=FULL;",
            )
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let receipt_columns = {
            let mut statement = connection
                .prepare("PRAGMA table_info(receipts)")
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            let columns = statement
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(|_| PipeBrokerFault::Unavailable)?
                .collect::<Result<std::collections::BTreeSet<_>, _>>()
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            columns
        };
        if !receipt_columns.contains("payload_bytes") {
            connection
                .execute_batch(
                    "BEGIN IMMEDIATE; \
                     ALTER TABLE receipts ADD COLUMN payload_bytes INTEGER NOT NULL DEFAULT 0;",
                )
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            #[cfg(test)]
            terminate_ozmafs_test_write_at("receipt_payload_bytes_after_alter", None, None);
            connection
                .execute_batch(
                    "UPDATE receipts SET payload_bytes=length(payload) WHERE payload_bytes=0; \
                     COMMIT;",
                )
                .map_err(|_| PipeBrokerFault::Unavailable)?;
        }
        if !receipt_columns.contains("outcome") {
            connection
                .execute_batch(
                    "BEGIN IMMEDIATE; \
                     ALTER TABLE receipts ADD COLUMN outcome TEXT NOT NULL DEFAULT 'committed';",
                )
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            #[cfg(test)]
            terminate_ozmafs_test_write_at("receipt_outcome_after_alter", None, None);
            connection
                .execute_batch(
                    "UPDATE receipts SET payload_bytes=length(payload) WHERE payload_bytes=0; \
                     COMMIT;",
                )
                .map_err(|_| PipeBrokerFault::Unavailable)?;
        }
        // Older split migrations could reach the outcome-column ALTER after
        // leaving committed receipt payloads with the default zero byte count.
        // Repair only committed rows: conflict/quota receipts intentionally
        // store an empty payload while retaining the attempted byte count.
        let has_unaccounted_committed_receipt: bool = connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM receipts \
                 WHERE outcome='committed' AND payload_bytes=0 AND length(payload)>0)",
                [],
                |row| row.get(0),
            )
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        if has_unaccounted_committed_receipt {
            connection
                .execute_batch(
                    "BEGIN IMMEDIATE; \
                     UPDATE receipts SET payload_bytes=length(payload) \
                       WHERE outcome='committed' AND payload_bytes=0 AND length(payload)>0; \
                     COMMIT;",
                )
                .map_err(|_| PipeBrokerFault::Unavailable)?;
        }
        let page_size: u64 = connection
            .query_row("PRAGMA page_size", [], |row| row.get(0))
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let max_pages = WINDOWS_OZMAFS_MAX_STORE_BYTES / page_size.max(1);
        connection
            .execute_batch(&format!("PRAGMA max_page_count={max_pages};"))
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let page_count: u64 = connection
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        if page_count > max_pages {
            return Err(PipeBrokerFault::ResourceExhausted);
        }
        if database_path.is_some() {
            let journal_mode: String = connection
                .query_row("PRAGMA journal_mode", [], |row| row.get(0))
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            let synchronous: i64 = connection
                .query_row("PRAGMA synchronous", [], |row| row.get(0))
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            if !journal_mode.eq_ignore_ascii_case("wal") || synchronous != 2 {
                return Err(PipeBrokerFault::Unavailable);
            }
        }
        if let Some(path) = database_path.as_deref() {
            validate_settings_database_path(path, false).map_err(|_| PipeBrokerFault::Denied)?;
            check_settings_sidecar(path, "-wal", false).map_err(|_| PipeBrokerFault::Denied)?;
            check_settings_sidecar(path, "-shm", false).map_err(|_| PipeBrokerFault::Denied)?;
        }
        if read_only {
            connection
                .execute_batch("PRAGMA query_only=ON;")
                .map_err(|_| PipeBrokerFault::Unavailable)?;
        }
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
            query_count: Arc::new(AtomicU64::new(0)),
            database_path: database_path.map(Arc::new),
            _path_lease: path_lease,
            logical_payload_limit: WINDOWS_OZMAFS_MAX_STORE_BYTES,
            file_entry_owner_limit: WINDOWS_OZMAFS_MAX_FILE_ENTRIES,
            file_entry_global_limit: WINDOWS_OZMAFS_MAX_FILE_ENTRIES,
            file_entry_change_owner_limit: WINDOWS_OZMAFS_MAX_FILE_ENTRY_CHANGES,
            file_entry_change_global_limit: WINDOWS_OZMAFS_MAX_FILE_ENTRY_CHANGES,
        })
    }

    pub fn query_count(&self) -> u64 {
        self.query_count.load(Ordering::Relaxed)
    }

    /// Move one owner-scoped logical path edge. This is a trusted provider
    /// operation; the current signed Windows ABI exposes no move request.
    pub fn move_file_entry(
        &mut self,
        owner: &str,
        from: &str,
        to: &str,
        replace: bool,
    ) -> Result<FileEntry, PipeBrokerFault> {
        validate_development_item_id(owner)?;
        validate_development_entry_path(from)?;
        validate_development_entry_path(to)?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        connection
            .execute_batch("PRAGMA query_only=OFF;")
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let result = (|| -> Result<FileEntry, PipeBrokerFault> {
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            let source: Option<(u64, String, u64)> = transaction
                .query_row(
                    "SELECT e.entry_id,e.item,h.revision FROM file_entries e \
                 JOIN heads h ON h.owner=e.owner AND h.item=e.item \
                 WHERE e.owner=?1 AND e.path=?2",
                    params![owner, from],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            let (entry_id, item, item_revision) = source.ok_or(PipeBrokerFault::NotFound)?;
            if from == to {
                transaction
                    .commit()
                    .map_err(|_| PipeBrokerFault::Unavailable)?;
                return Ok(FileEntry {
                    entry_id,
                    path: from.to_owned(),
                    item,
                    item_revision,
                });
            }
            let destination: Option<u64> = transaction
                .query_row(
                    "SELECT entry_id FROM file_entries WHERE owner=?1 AND path=?2",
                    params![owner, to],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            if destination.is_some() && !replace {
                return Err(PipeBrokerFault::Conflict);
            }
            if let Some(displaced) = destination {
                transaction
                    .execute(
                        "DELETE FROM file_entries WHERE owner=?1 AND entry_id=?2",
                        params![owner, displaced],
                    )
                    .map_err(|_| PipeBrokerFault::Unavailable)?;
            }
            transaction
                .execute(
                    "UPDATE file_entries SET path=?3 WHERE owner=?1 AND entry_id=?2",
                    params![owner, entry_id, to],
                )
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            #[cfg(test)]
            terminate_ozmafs_test_write_at("move_file_entry_after_entry", None, None);
            let sequence: u64 = transaction
                .query_row(
                    "SELECT COALESCE(MAX(sequence),0)+1 FROM file_entry_changes WHERE owner=?1",
                    params![owner],
                    |row| row.get(0),
                )
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            let owner_change_count: u64 = transaction
                .query_row(
                    "SELECT count(*) FROM file_entry_changes WHERE owner=?1",
                    params![owner],
                    |row| row.get(0),
                )
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            let total_change_count: u64 = transaction
                .query_row("SELECT count(*) FROM file_entry_changes", [], |row| {
                    row.get(0)
                })
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            if owner_change_count >= self.file_entry_change_owner_limit
                || total_change_count >= self.file_entry_change_global_limit
            {
                return Err(PipeBrokerFault::ResourceExhausted);
            }
            transaction
            .execute(
                "INSERT INTO file_entry_changes(owner,sequence,kind,entry_id,old_path,path,item,item_revision,replaced_entry_id) \
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    owner,
                    sequence,
                    if destination.is_some() { "replaced" } else { "moved" },
                    entry_id,
                    from,
                    to,
                    item,
                    item_revision,
                    destination,
                ],
            )
            .map_err(|_| PipeBrokerFault::Unavailable)?;
            transaction
                .commit()
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            Ok(FileEntry {
                entry_id,
                path: to.to_owned(),
                item,
                item_revision,
            })
        })();
        connection
            .execute_batch("PRAGMA query_only=ON;")
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        result
    }

    fn mutate_file_entry_with_receipt(
        &mut self,
        owner: &str,
        request_id: &str,
        operation: &str,
        request_hash: &str,
        body: FileEntryMutationBody<'_>,
    ) -> Result<FileEntry, PipeBrokerFault> {
        validate_development_item_id(owner)?;
        if request_id.len() != 64
            || !request_id
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(PipeBrokerFault::InvalidRequest);
        }
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        connection
            .execute_batch("PRAGMA query_only=OFF;")
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let result = (|| -> Result<FileEntry, PipeBrokerFault> {
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            if let Some((old_operation, old_hash, response_json)) = transaction
                .query_row(
                    "SELECT operation,request_sha256,response_json \
                     FROM file_entry_mutation_receipts WHERE owner=?1 AND request_id=?2",
                    params![owner, request_id],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    },
                )
                .optional()
                .map_err(|_| PipeBrokerFault::Unavailable)?
            {
                if old_operation != operation || old_hash != request_hash {
                    return Err(PipeBrokerFault::Conflict);
                }
                let response = serde_json::from_str(&response_json)
                    .map_err(|_| PipeBrokerFault::Unavailable)?;
                transaction
                    .commit()
                    .map_err(|_| PipeBrokerFault::Unavailable)?;
                return Ok(response);
            }

            let owner_receipt_count: u64 = transaction
                .query_row(
                    "SELECT count(*) FROM file_entry_mutation_receipts WHERE owner=?1",
                    params![owner],
                    |row| row.get(0),
                )
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            let total_receipt_count: u64 = transaction
                .query_row(
                    "SELECT count(*) FROM file_entry_mutation_receipts",
                    [],
                    |row| row.get(0),
                )
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            if owner_receipt_count >= WINDOWS_OZMAFS_MAX_FILE_ENTRY_MUTATION_RECEIPTS
                || total_receipt_count >= WINDOWS_OZMAFS_MAX_FILE_ENTRY_MUTATION_RECEIPTS
            {
                return Err(PipeBrokerFault::ResourceExhausted);
            }

            let response = match body {
                FileEntryMutationBody::Create(request) => {
                    validate_development_item_id(&request.item)?;
                    validate_development_entry_path(&request.path)?;
                    let item_revision: Option<u64> = transaction
                        .query_row(
                            "SELECT revision FROM heads WHERE owner=?1 AND item=?2",
                            params![owner, request.item],
                            |row| row.get(0),
                        )
                        .optional()
                        .map_err(|_| PipeBrokerFault::Unavailable)?;
                    let item_revision = item_revision.ok_or(PipeBrokerFault::NotFound)?;
                    let existing: Option<u64> = transaction
                        .query_row(
                            "SELECT entry_id FROM file_entries WHERE owner=?1 AND path=?2",
                            params![owner, request.path],
                            |row| row.get(0),
                        )
                        .optional()
                        .map_err(|_| PipeBrokerFault::Unavailable)?;
                    if existing.is_some() && !request.replace {
                        return Err(PipeBrokerFault::Conflict);
                    }
                    if existing.is_none() {
                        let owner_count: u64 = transaction
                            .query_row(
                                "SELECT count(*) FROM file_entries WHERE owner=?1",
                                params![owner],
                                |row| row.get(0),
                            )
                            .map_err(|_| PipeBrokerFault::Unavailable)?;
                        let total_count: u64 = transaction
                            .query_row("SELECT count(*) FROM file_entries", [], |row| row.get(0))
                            .map_err(|_| PipeBrokerFault::Unavailable)?;
                        if owner_count >= self.file_entry_owner_limit
                            || total_count >= self.file_entry_global_limit
                        {
                            return Err(PipeBrokerFault::ResourceExhausted);
                        }
                    }
                    if let Some(entry_id) = existing {
                        transaction
                            .execute(
                                "DELETE FROM file_entries WHERE owner=?1 AND entry_id=?2",
                                params![owner, entry_id],
                            )
                            .map_err(|_| PipeBrokerFault::Unavailable)?;
                    }
                    transaction
                        .execute(
                            "INSERT INTO file_entries(owner,path,item) VALUES(?1,?2,?3)",
                            params![owner, request.path, request.item],
                        )
                        .map_err(|_| PipeBrokerFault::Unavailable)?;
                    let entry_id = transaction.last_insert_rowid() as u64;
                    let sequence = self.next_file_entry_change(&transaction, owner)?;
                    transaction
                        .execute(
                            "INSERT INTO file_entry_changes(owner,sequence,kind,entry_id,old_path,path,item,item_revision,replaced_entry_id) \
                             VALUES(?1,?2,?3,?4,NULL,?5,?6,?7,?8)",
                            params![
                                owner,
                                sequence,
                                if existing.is_some() { "replaced" } else { "created" },
                                entry_id,
                                request.path,
                                request.item,
                                item_revision,
                                existing,
                            ],
                        )
                        .map_err(|_| PipeBrokerFault::Unavailable)?;
                    #[cfg(any(test, feature = "scm-test-failpoints"))]
                    terminate_ozmafs_test_write_at(
                        "entry_mutation_before_receipt",
                        Some(owner),
                        Some(&request.item),
                    );
                    FileEntry {
                        entry_id,
                        path: request.path.to_owned(),
                        item: request.item.to_owned(),
                        item_revision,
                    }
                }
                FileEntryMutationBody::Move(request) => {
                    validate_development_entry_path(&request.from)?;
                    validate_development_entry_path(&request.to)?;
                    let source: Option<(u64, String, u64)> = transaction
                        .query_row(
                            "SELECT e.entry_id,e.item,h.revision FROM file_entries e \
                             JOIN heads h ON h.owner=e.owner AND h.item=e.item \
                             WHERE e.owner=?1 AND e.path=?2",
                            params![owner, request.from],
                            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                        )
                        .optional()
                        .map_err(|_| PipeBrokerFault::Unavailable)?;
                    let (entry_id, item, item_revision) =
                        source.ok_or(PipeBrokerFault::NotFound)?;
                    if request.from != request.to {
                        let destination: Option<u64> = transaction
                            .query_row(
                                "SELECT entry_id FROM file_entries WHERE owner=?1 AND path=?2",
                                params![owner, request.to],
                                |row| row.get(0),
                            )
                            .optional()
                            .map_err(|_| PipeBrokerFault::Unavailable)?;
                        if destination.is_some() && !request.replace {
                            return Err(PipeBrokerFault::Conflict);
                        }
                        if let Some(displaced) = destination {
                            transaction
                                .execute(
                                    "DELETE FROM file_entries WHERE owner=?1 AND entry_id=?2",
                                    params![owner, displaced],
                                )
                                .map_err(|_| PipeBrokerFault::Unavailable)?;
                        }
                        transaction
                            .execute(
                                "UPDATE file_entries SET path=?3 WHERE owner=?1 AND entry_id=?2",
                                params![owner, entry_id, request.to],
                            )
                            .map_err(|_| PipeBrokerFault::Unavailable)?;
                        let sequence = self.next_file_entry_change(&transaction, owner)?;
                        transaction
                            .execute(
                                "INSERT INTO file_entry_changes(owner,sequence,kind,entry_id,old_path,path,item,item_revision,replaced_entry_id) \
                                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                                params![
                                    owner,
                                    sequence,
                                    if destination.is_some() { "replaced" } else { "moved" },
                                    entry_id,
                                    request.from,
                                    request.to,
                                    item,
                                    item_revision,
                                    destination,
                                ],
                            )
                            .map_err(|_| PipeBrokerFault::Unavailable)?;
                        #[cfg(any(test, feature = "scm-test-failpoints"))]
                        terminate_ozmafs_test_write_at(
                            "entry_mutation_before_receipt",
                            Some(owner),
                            Some(&item),
                        );
                    }
                    FileEntry {
                        entry_id,
                        path: request.to.to_owned(),
                        item,
                        item_revision,
                    }
                }
            };
            let response_json =
                serde_json::to_string(&response).map_err(|_| PipeBrokerFault::Unavailable)?;
            transaction
                .execute(
                    "INSERT INTO file_entry_mutation_receipts(owner,request_id,operation,request_sha256,response_json) \
                     VALUES(?1,?2,?3,?4,?5)",
                    params![owner, request_id, operation, request_hash, response_json],
                )
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            transaction
                .commit()
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            Ok(response)
        })();
        connection
            .execute_batch("PRAGMA query_only=ON;")
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        result
    }

    fn next_file_entry_change(
        &self,
        transaction: &rusqlite::Transaction<'_>,
        owner: &str,
    ) -> Result<u64, PipeBrokerFault> {
        let sequence: u64 = transaction
            .query_row(
                "SELECT COALESCE(MAX(sequence),0)+1 FROM file_entry_changes WHERE owner=?1",
                params![owner],
                |row| row.get(0),
            )
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let owner_count: u64 = transaction
            .query_row(
                "SELECT count(*) FROM file_entry_changes WHERE owner=?1",
                params![owner],
                |row| row.get(0),
            )
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let total_count: u64 = transaction
            .query_row("SELECT count(*) FROM file_entry_changes", [], |row| {
                row.get(0)
            })
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        if owner_count >= self.file_entry_change_owner_limit
            || total_count >= self.file_entry_change_global_limit
        {
            return Err(PipeBrokerFault::ResourceExhausted);
        }
        Ok(sequence)
    }

    /// Trusted host-side seed/mutation helper. Application requests cannot
    /// reach this API; it atomically writes one revision and one path edge.
    pub fn seed_file_entry(
        &mut self,
        owner: &str,
        path: &str,
        item: &str,
        payload: &[u8],
    ) -> Result<FileEntry, PipeBrokerFault> {
        validate_development_entry_path(path)?;
        validate_development_item_id(owner)?;
        validate_development_item_id(item)?;
        if payload.len() > WINDOWS_OZMAFS_MAX_ITEM_BYTES {
            return Err(PipeBrokerFault::InvalidRequest);
        }
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        connection
            .execute_batch("PRAGMA query_only=OFF;")
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        ensure_windows_ozmafs_capacity(
            &transaction,
            owner,
            item,
            payload.len() as u64,
            true,
            self.database_path.as_deref().map(|path| path.as_path()),
            0,
            self.logical_payload_limit,
        )?;
        let revision: u64 = transaction
            .query_row(
                "SELECT COALESCE(MAX(revision),0)+1 FROM revisions",
                [],
                |row| row.get(0),
            )
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let digest = format!("{:x}", Sha256::digest(payload));
        transaction
            .execute(
                "INSERT INTO revisions(owner,item,revision,digest,payload) VALUES(?1,?2,?3,?4,?5)",
                params![owner, item, revision, digest, payload],
            )
            .map_err(|_| PipeBrokerFault::Conflict)?;
        transaction
            .execute(
                "INSERT INTO heads(owner,item,revision) VALUES(?1,?2,?3) \
             ON CONFLICT(owner,item) DO UPDATE SET revision=excluded.revision",
                params![owner, item, revision],
            )
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let existing: Option<u64> = transaction
            .query_row(
                "SELECT entry_id FROM file_entries WHERE owner=?1 AND path=?2",
                params![owner, path],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        if existing.is_none() {
            let owner_count: u64 = transaction
                .query_row(
                    "SELECT count(*) FROM file_entries WHERE owner=?1",
                    params![owner],
                    |row| row.get(0),
                )
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            let total_count: u64 = transaction
                .query_row("SELECT count(*) FROM file_entries", [], |row| row.get(0))
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            if owner_count >= self.file_entry_owner_limit
                || total_count >= self.file_entry_global_limit
            {
                return Err(PipeBrokerFault::ResourceExhausted);
            }
        }
        if let Some(entry_id) = existing {
            transaction
                .execute(
                    "DELETE FROM file_entries WHERE owner=?1 AND entry_id=?2",
                    params![owner, entry_id],
                )
                .map_err(|_| PipeBrokerFault::Unavailable)?;
        }
        transaction
            .execute(
                "INSERT INTO file_entries(owner,path,item) VALUES(?1,?2,?3)",
                params![owner, path, item],
            )
            .map_err(|_| PipeBrokerFault::Conflict)?;
        let entry_id = transaction.last_insert_rowid() as u64;
        #[cfg(test)]
        terminate_ozmafs_test_write_at("seed_file_entry_after_entry", None, None);
        let sequence: u64 = transaction
            .query_row(
                "SELECT COALESCE(MAX(sequence),0)+1 FROM file_entry_changes WHERE owner=?1",
                params![owner],
                |row| row.get(0),
            )
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let owner_change_count: u64 = transaction
            .query_row(
                "SELECT count(*) FROM file_entry_changes WHERE owner=?1",
                params![owner],
                |row| row.get(0),
            )
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let total_change_count: u64 = transaction
            .query_row("SELECT count(*) FROM file_entry_changes", [], |row| {
                row.get(0)
            })
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        if owner_change_count >= self.file_entry_change_owner_limit
            || total_change_count >= self.file_entry_change_global_limit
        {
            return Err(PipeBrokerFault::ResourceExhausted);
        }
        transaction.execute(
            "INSERT INTO file_entry_changes(owner,sequence,kind,entry_id,old_path,path,item,item_revision,replaced_entry_id) \
             VALUES(?1,?2,?3,?4,NULL,?5,?6,?7,?8)",
            params![owner, sequence, if existing.is_some() { "replaced" } else { "created" }, entry_id, path, item, revision, existing],
        ).map_err(|_| PipeBrokerFault::Unavailable)?;
        transaction
            .commit()
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        connection
            .execute_batch("PRAGMA query_only=ON;")
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        Ok(FileEntry {
            entry_id,
            path: path.to_owned(),
            item: item.to_owned(),
            item_revision: revision,
        })
    }

    fn begin_query(&self) -> Result<std::sync::MutexGuard<'_, Connection>, PipeBrokerFault> {
        self.query_count.fetch_add(1, Ordering::Relaxed);
        self.connection
            .lock()
            .map_err(|_| PipeBrokerFault::Unavailable)
    }
}

impl FileEntryReadProvider for SqliteFileEntryReadProvider {
    fn lookup(&mut self, owner: &str, path: &str) -> Result<FileEntry, PipeBrokerFault> {
        validate_development_entry_path(path)?;
        let connection = self.begin_query()?;
        connection
            .query_row(
                "SELECT e.entry_id,e.path,e.item,h.revision FROM file_entries e \
                 JOIN heads h ON h.owner=e.owner AND h.item=e.item \
                 WHERE e.owner=?1 AND e.path=?2",
                params![owner, path],
                |row| {
                    Ok(FileEntry {
                        entry_id: row.get(0)?,
                        path: row.get(1)?,
                        item: row.get(2)?,
                        item_revision: row.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(|_| PipeBrokerFault::Unavailable)?
            .ok_or(PipeBrokerFault::NotFound)
    }

    fn feed(
        &mut self,
        owner: &str,
        cursor: Option<&FileEntryFeedCursor>,
        limit: usize,
    ) -> Result<FileEntryFeedPage, PipeBrokerFault> {
        validate_development_entry_page(limit)?;
        let mut connection = self.begin_query()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let watermark: u64 = transaction
            .query_row(
                "SELECT COALESCE(MAX(sequence),0) FROM file_entry_changes WHERE owner=?1",
                params![owner],
                |row| row.get(0),
            )
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let after = if let Some(cursor) = cursor {
            if cursor.owner != owner
                || cursor.watermark != watermark
                || cursor.after_sequence > watermark
            {
                return Err(PipeBrokerFault::InvalidRequest);
            }
            cursor.after_sequence
        } else {
            0
        };
        let mut statement = transaction
            .prepare(
                "SELECT sequence,kind,entry_id,old_path,path,item,item_revision,replaced_entry_id \
                 FROM file_entry_changes WHERE owner=?1 AND sequence>?2 AND sequence<=?3 \
                 ORDER BY sequence LIMIT ?4",
            )
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let mut rows = statement
            .query(params![owner, after, watermark, (limit + 1) as u64])
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next().map_err(|_| PipeBrokerFault::Unavailable)? {
            entries.push(FileEntryChange {
                sequence: row.get(0).map_err(|_| PipeBrokerFault::Unavailable)?,
                kind: parse_development_entry_change_kind(
                    &row.get::<_, String>(1)
                        .map_err(|_| PipeBrokerFault::Unavailable)?,
                )?,
                entry_id: row.get(2).map_err(|_| PipeBrokerFault::Unavailable)?,
                old_path: row.get(3).map_err(|_| PipeBrokerFault::Unavailable)?,
                path: row.get(4).map_err(|_| PipeBrokerFault::Unavailable)?,
                item: row.get(5).map_err(|_| PipeBrokerFault::Unavailable)?,
                item_revision: row.get(6).map_err(|_| PipeBrokerFault::Unavailable)?,
                replaced_entry_id: row.get(7).map_err(|_| PipeBrokerFault::Unavailable)?,
            });
        }
        drop(rows);
        drop(statement);
        let has_more = entries.len() > limit;
        entries.truncate(limit);
        let next = if has_more {
            entries.last().map(|entry| FileEntryFeedCursor {
                owner: owner.to_owned(),
                watermark,
                after_sequence: entry.sequence,
            })
        } else {
            None
        };
        transaction
            .commit()
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        Ok(FileEntryFeedPage {
            watermark,
            entries,
            next,
        })
    }

    fn snapshot(
        &mut self,
        owner: &str,
        cursor: Option<&FileEntrySnapshotCursor>,
        limit: usize,
    ) -> Result<FileEntrySnapshotPage, PipeBrokerFault> {
        validate_development_entry_page(limit)?;
        let mut connection = self.begin_query()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let entry_sequence: u64 = transaction
            .query_row(
                "SELECT COALESCE(MAX(sequence),0) FROM file_entry_changes WHERE owner=?1",
                params![owner],
                |row| row.get(0),
            )
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let content_sequence: u64 = transaction
            .query_row("SELECT count(*) FROM revisions", [], |row| row.get(0))
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let after_path = if let Some(cursor) = cursor {
            if cursor.owner != owner
                || cursor.entry_sequence != entry_sequence
                || cursor.content_sequence != content_sequence
                || validate_development_entry_path(&cursor.after_path).is_err()
            {
                return Err(PipeBrokerFault::InvalidRequest);
            }
            Some(cursor.after_path.as_str())
        } else {
            None
        };
        let mut statement = transaction
            .prepare(
                "SELECT e.entry_id,e.path,e.item,h.revision \
                 FROM file_entries e JOIN heads h ON h.owner=e.owner AND h.item=e.item \
                 WHERE e.owner=?1 AND (?2 IS NULL OR e.path>?2) \
                 ORDER BY e.path LIMIT ?3",
            )
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let mut rows = statement
            .query(params![owner, after_path, (limit + 1) as u64])
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next().map_err(|_| PipeBrokerFault::Unavailable)? {
            entries.push(FileEntry {
                entry_id: row.get(0).map_err(|_| PipeBrokerFault::Unavailable)?,
                path: row.get(1).map_err(|_| PipeBrokerFault::Unavailable)?,
                item: row.get(2).map_err(|_| PipeBrokerFault::Unavailable)?,
                item_revision: row.get(3).map_err(|_| PipeBrokerFault::Unavailable)?,
            });
        }
        drop(rows);
        drop(statement);
        let has_more = entries.len() > limit;
        entries.truncate(limit);
        let next = if has_more {
            entries.last().map(|entry| FileEntrySnapshotCursor {
                owner: owner.to_owned(),
                entry_sequence,
                content_sequence,
                after_path: entry.path.clone(),
            })
        } else {
            None
        };
        transaction
            .commit()
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        Ok(FileEntrySnapshotPage {
            entry_sequence,
            content_sequence,
            entries,
            next,
        })
    }
}

impl FileEntryMutationProvider for SqliteFileEntryReadProvider {
    fn create(
        &mut self,
        owner: &str,
        request_id: &str,
        body: &FileEntryCreateRequest,
    ) -> Result<FileEntry, PipeBrokerFault> {
        let payload = serde_json::json!({
            "item": body.item,
            "path": body.path,
            "replace": body.replace,
        });
        let request_hash = file_entry_mutation_request_hash("ozma_fs_entry_create", payload)?;
        self.mutate_file_entry_with_receipt(
            owner,
            request_id,
            "ozma_fs_entry_create",
            &request_hash,
            FileEntryMutationBody::Create(body),
        )
    }

    fn move_entry(
        &mut self,
        owner: &str,
        request_id: &str,
        body: &FileEntryMoveRequest,
    ) -> Result<FileEntry, PipeBrokerFault> {
        let payload = serde_json::json!({
            "from": body.from,
            "to": body.to,
            "replace": body.replace,
        });
        let request_hash = file_entry_mutation_request_hash("ozma_fs_entry_move", payload)?;
        self.mutate_file_entry_with_receipt(
            owner,
            request_id,
            "ozma_fs_entry_move",
            &request_hash,
            FileEntryMutationBody::Move(body),
        )
    }
}

fn file_entry_mutation_request_hash(
    operation: &str,
    payload: Value,
) -> Result<String, PipeBrokerFault> {
    let canonical =
        serde_json::to_vec(&(operation, payload)).map_err(|_| PipeBrokerFault::InvalidRequest)?;
    Ok(format!("{:x}", Sha256::digest(canonical)))
}

impl ItemStoreProvider for SqliteFileEntryReadProvider {
    fn get(
        &mut self,
        owner: &str,
        item: &str,
        revision: Option<u64>,
    ) -> Result<StoredItem, PipeBrokerFault> {
        validate_development_item_id(owner)?;
        validate_development_item_id(item)?;
        let connection = self.begin_query()?;
        let selected = if let Some(revision) = revision {
            connection.query_row(
                "SELECT revision,digest,payload FROM revisions WHERE owner=?1 AND item=?2 AND revision=?3",
                params![owner, item, revision],
                |row| Ok(StoredItem { revision: row.get(0)?, digest: row.get(1)?, bytes: row.get(2)? }),
            ).optional()
        } else {
            connection.query_row(
                "SELECT r.revision,r.digest,r.payload FROM heads h JOIN revisions r \
                 ON r.owner=h.owner AND r.item=h.item AND r.revision=h.revision \
                 WHERE h.owner=?1 AND h.item=?2",
                params![owner, item],
                |row| Ok(StoredItem { revision: row.get(0)?, digest: row.get(1)?, bytes: row.get(2)? }),
            ).optional()
        }.map_err(|_| PipeBrokerFault::Unavailable)?;
        selected.ok_or(PipeBrokerFault::NotFound)
    }

    fn put(
        &mut self,
        owner: &str,
        item: &str,
        request_id: &str,
        expected_revision: u64,
        bytes: &[u8],
    ) -> Result<ItemPutReceipt, PipeBrokerFault> {
        validate_development_item_id(owner)?;
        validate_development_item_id(item)?;
        validate_development_item_id(request_id)?;
        if bytes.len() > 8 * 1024 {
            return Err(PipeBrokerFault::ResourceExhausted);
        }
        let digest = format!("{:x}", Sha256::digest(bytes));
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        connection
            .execute_batch("PRAGMA query_only=OFF;")
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        if let Some((old_item, old_expected, old_digest, old_bytes, result_revision, current_revision, outcome)) = transaction.query_row(
            "SELECT item,expected_revision,digest,payload_bytes,result_revision,current_revision,outcome FROM receipts WHERE owner=?1 AND request_id=?2",
            params![owner, request_id],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, u64>(1)?, row.get::<_, String>(2)?, row.get::<_, u64>(3)?, row.get::<_, Option<u64>>(4)?, row.get::<_, Option<u64>>(5)?, row.get::<_, String>(6)?)),
        ).optional().map_err(|_| PipeBrokerFault::Unavailable)? {
            if old_item != item || old_expected != expected_revision || old_digest != digest || old_bytes != bytes.len() as u64 {
                return Err(PipeBrokerFault::Conflict);
            }
            let receipt = if let Some(revision) = result_revision {
                ItemPutReceipt { request_id: request_id.to_owned(), revision: Some(revision), outcome: ItemPutOutcome::Committed }
            } else if outcome == "quota_exceeded" {
                ItemPutReceipt { request_id: request_id.to_owned(), revision: None, outcome: ItemPutOutcome::QuotaExceeded }
            } else {
                ItemPutReceipt { request_id: request_id.to_owned(), revision: None, outcome: ItemPutOutcome::Conflict { current_revision: current_revision.unwrap_or(0) } }
            };
            transaction.commit().map_err(|_| PipeBrokerFault::Unavailable)?;
            connection.execute_batch("PRAGMA query_only=ON;").map_err(|_| PipeBrokerFault::Unavailable)?;
            return Ok(receipt);
        }
        let current_revision: Option<u64> = transaction
            .query_row(
                "SELECT revision FROM heads WHERE owner=?1 AND item=?2",
                params![owner, item],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let receipt_count: u64 = transaction
            .query_row("SELECT count(*) FROM receipts", [], |row| row.get(0))
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let owner_receipt_count: u64 = transaction
            .query_row(
                "SELECT count(*) FROM receipts WHERE owner=?1",
                params![owner],
                |row| row.get(0),
            )
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        if receipt_count >= WINDOWS_OZMAFS_MAX_RECEIPTS
            || owner_receipt_count >= WINDOWS_OZMAFS_MAX_RECEIPTS
        {
            transaction
                .rollback()
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            connection
                .execute_batch("PRAGMA query_only=ON;")
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            return Err(PipeBrokerFault::ResourceExhausted);
        }
        if current_revision.unwrap_or(0) != expected_revision {
            transaction.execute(
                "INSERT INTO receipts(owner,request_id,item,expected_revision,digest,payload,payload_bytes,result_revision,current_revision,outcome) VALUES(?1,?2,?3,?4,?5,x'',?6,NULL,?7,'conflict')",
                params![owner, request_id, item, expected_revision, digest, bytes.len() as u64, current_revision.unwrap_or(0)],
            ).map_err(|_| PipeBrokerFault::Unavailable)?;
            transaction
                .commit()
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            connection
                .execute_batch("PRAGMA query_only=ON;")
                .map_err(|_| PipeBrokerFault::Unavailable)?;
            return Ok(ItemPutReceipt {
                request_id: request_id.to_owned(),
                revision: None,
                outcome: ItemPutOutcome::Conflict {
                    current_revision: current_revision.unwrap_or(0),
                },
            });
        }
        let capacity = ensure_windows_ozmafs_capacity(
            &transaction,
            owner,
            item,
            bytes.len() as u64,
            true,
            self.database_path.as_deref().map(|path| path.as_path()),
            bytes.len() as u64,
            self.logical_payload_limit,
        );
        match capacity {
            Ok(()) => {}
            Err(PipeBrokerFault::ResourceExhausted) => {
                transaction.execute(
                    "INSERT INTO receipts(owner,request_id,item,expected_revision,digest,payload,payload_bytes,result_revision,current_revision,outcome) VALUES(?1,?2,?3,?4,?5,x'',?6,NULL,?7,'quota_exceeded')",
                    params![owner, request_id, item, expected_revision, digest, bytes.len() as u64, current_revision.unwrap_or(0)],
                ).map_err(|_| PipeBrokerFault::Unavailable)?;
                transaction
                    .commit()
                    .map_err(|_| PipeBrokerFault::Unavailable)?;
                connection
                    .execute_batch("PRAGMA query_only=ON;")
                    .map_err(|_| PipeBrokerFault::Unavailable)?;
                return Ok(ItemPutReceipt {
                    request_id: request_id.to_owned(),
                    revision: None,
                    outcome: ItemPutOutcome::QuotaExceeded,
                });
            }
            Err(error) => {
                transaction
                    .rollback()
                    .map_err(|_| PipeBrokerFault::Unavailable)?;
                connection
                    .execute_batch("PRAGMA query_only=ON;")
                    .map_err(|_| PipeBrokerFault::Unavailable)?;
                return Err(error);
            }
        }
        let next: u64 = transaction
            .query_row(
                "SELECT COALESCE(MAX(revision),0)+1 FROM revisions",
                [],
                |row| row.get(0),
            )
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        transaction
            .execute(
                "INSERT INTO revisions(owner,item,revision,digest,payload) VALUES(?1,?2,?3,?4,?5)",
                params![owner, item, next, digest, bytes],
            )
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        transaction.execute(
            "INSERT INTO heads(owner,item,revision) VALUES(?1,?2,?3) ON CONFLICT(owner,item) DO UPDATE SET revision=excluded.revision",
            params![owner, item, next],
        ).map_err(|_| PipeBrokerFault::Unavailable)?;
        #[cfg(any(test, feature = "scm-test-failpoints"))]
        terminate_ozmafs_test_write_at("item_put_after_head", Some(owner), Some(item));
        transaction.execute(
            "INSERT INTO receipts(owner,request_id,item,expected_revision,digest,payload,payload_bytes,result_revision,current_revision,outcome) VALUES(?1,?2,?3,?4,?5,x'',?6,?7,?7,'committed')",
            params![owner, request_id, item, expected_revision, digest, bytes.len() as u64, next],
        ).map_err(|_| PipeBrokerFault::Unavailable)?;
        transaction
            .commit()
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        connection
            .execute_batch("PRAGMA query_only=ON;")
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        Ok(ItemPutReceipt {
            request_id: request_id.to_owned(),
            revision: Some(next),
            outcome: ItemPutOutcome::Committed,
        })
    }
}

impl ItemCommittedFeedProvider for SqliteFileEntryReadProvider {
    fn committed_feed(
        &mut self,
        owner: &str,
        after_sequence: u64,
        limit: usize,
    ) -> Result<ItemCommittedFeedPage, PipeBrokerFault> {
        validate_development_item_id(owner)?;
        if !(1..=128).contains(&limit) {
            return Err(PipeBrokerFault::InvalidRequest);
        }
        let mut connection = self.begin_query()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let count: u64 = transaction
            .query_row(
                "SELECT count(*) FROM revisions WHERE owner=?1",
                params![owner],
                |row| row.get(0),
            )
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        if after_sequence > count {
            return Err(PipeBrokerFault::InvalidRequest);
        }
        let mut statement = transaction
            .prepare(
                "SELECT item,revision,digest,length(payload) FROM revisions \
                 WHERE owner=?1 ORDER BY revision LIMIT ?2 OFFSET ?3",
            )
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let mut rows = statement
            .query(params![owner, limit, after_sequence])
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next().map_err(|_| PipeBrokerFault::Unavailable)? {
            entries.push(ItemCommittedFeedEntry {
                sequence: after_sequence + entries.len() as u64 + 1,
                item: row.get(0).map_err(|_| PipeBrokerFault::Unavailable)?,
                revision: row.get(1).map_err(|_| PipeBrokerFault::Unavailable)?,
                digest: row.get(2).map_err(|_| PipeBrokerFault::Unavailable)?,
                bytes: row.get(3).map_err(|_| PipeBrokerFault::Unavailable)?,
            });
        }
        drop(rows);
        drop(statement);
        let next_sequence = after_sequence + entries.len() as u64;
        transaction
            .commit()
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        Ok(ItemCommittedFeedPage {
            entries,
            next_sequence,
            has_more: next_sequence < count,
        })
    }
}

#[cfg(any(test, feature = "scm-test-failpoints"))]
fn terminate_ozmafs_test_write_at(point: &str, owner: Option<&str>, item: Option<&str>) {
    const FAILPOINT_ENV: &str = "OZMAOS_TEST_OZMAFS_CRASH_AT";
    const OWNER_ENV: &str = "OZMAOS_TEST_OZMAFS_CRASH_OWNER";
    const ITEM_ENV: &str = "OZMAOS_TEST_OZMAFS_CRASH_ITEM";
    let point_matches = std::env::var(FAILPOINT_ENV).is_ok_and(|configured| configured == point);
    let target_matches = ozmafs_test_write_target_matches(
        std::env::var(OWNER_ENV).ok().as_deref(),
        std::env::var(ITEM_ENV).ok().as_deref(),
        owner,
        item,
    );
    if point_matches && target_matches {
        // This deliberately skips Rust destructors so SQLite must recover the
        // open transaction from the process crash, rather than a Rust rollback.
        std::process::exit(86);
    }
}

#[cfg(any(test, feature = "scm-test-failpoints"))]
fn ozmafs_test_write_target_matches(
    target_owner: Option<&str>,
    target_item: Option<&str>,
    owner: Option<&str>,
    item: Option<&str>,
) -> bool {
    match (target_owner, target_item, owner, item) {
        (None, None, _, _) => true,
        (Some(target_owner), Some(target_item), Some(owner), Some(item)) => {
            target_owner == owner && target_item == item
        }
        _ => false,
    }
}

#[cfg(test)]
mod ozmafs_failpoint_target_tests {
    use super::ozmafs_test_write_target_matches;

    #[test]
    fn failpoint_target_is_owner_and_item_scoped() {
        assert!(ozmafs_test_write_target_matches(
            Some("owner-a"),
            Some("item-a"),
            Some("owner-a"),
            Some("item-a")
        ));
        assert!(!ozmafs_test_write_target_matches(
            Some("owner-a"),
            Some("item-a"),
            Some("owner-b"),
            Some("item-a")
        ));
        assert!(!ozmafs_test_write_target_matches(
            Some("owner-a"),
            Some("item-a"),
            Some("owner-a"),
            Some("item-b")
        ));
        assert!(!ozmafs_test_write_target_matches(
            Some("owner-a"),
            None,
            Some("owner-a"),
            Some("item-a")
        ));
    }
}

fn validate_windows_ozmafs_schema(connection: &Connection) -> Result<(), PipeBrokerFault> {
    let integrity: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(|_| PipeBrokerFault::Unavailable)?;
    if integrity != "ok" {
        return Err(PipeBrokerFault::Unavailable);
    }
    let has_file_entry_mutation_receipts: bool = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master \
             WHERE type='table' AND name='file_entry_mutation_receipts')",
            [],
            |row| row.get(0),
        )
        .map_err(|_| PipeBrokerFault::Unavailable)?;
    for (table, required) in [
        (
            "revisions",
            &["revision", "owner", "item", "digest", "payload"][..],
        ),
        ("heads", &["owner", "item", "revision"][..]),
        (
            "receipts",
            &[
                "owner",
                "request_id",
                "item",
                "expected_revision",
                "digest",
                "payload",
                "result_revision",
                "current_revision",
            ][..],
        ),
        ("file_entries", &["entry_id", "owner", "path", "item"][..]),
        (
            "file_entry_changes",
            &[
                "owner",
                "sequence",
                "kind",
                "entry_id",
                "old_path",
                "path",
                "item",
                "item_revision",
                "replaced_entry_id",
            ][..],
        ),
    ] {
        let mut statement = connection
            .prepare(&format!("PRAGMA table_info({table})"))
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let columns = statement
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|_| PipeBrokerFault::Unavailable)?
            .collect::<Result<std::collections::BTreeSet<_>, _>>()
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        if required.iter().any(|name| !columns.contains(*name)) {
            return Err(PipeBrokerFault::Unavailable);
        }
    }
    if has_file_entry_mutation_receipts {
        let mut statement = connection
            .prepare("PRAGMA table_info(file_entry_mutation_receipts)")
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let columns = statement
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|_| PipeBrokerFault::Unavailable)?
            .collect::<Result<std::collections::BTreeSet<_>, _>>()
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        if [
            "owner",
            "request_id",
            "operation",
            "request_sha256",
            "response_json",
        ]
        .iter()
        .any(|name| !columns.contains(*name))
        {
            return Err(PipeBrokerFault::Unavailable);
        }
    }
    for (table, constraints) in [
        (
            "revisions",
            &[
                "revisionintegerprimarykeyautoincrement",
                "unique(owner,item,revision)",
            ][..],
        ),
        (
            "heads",
            &[
                "primarykey(owner,item)",
                "foreignkey(owner,item,revision)referencesrevisions(owner,item,revision)",
            ][..],
        ),
        ("receipts", &["primarykey(owner,request_id)"][..]),
        (
            "file_entries",
            &[
                "unique(owner,path)",
                "unique(owner,entry_id)",
                "foreignkey(owner,item)referencesheads(owner,item)",
            ][..],
        ),
        (
            "file_entry_changes",
            &[
                "primarykey(owner,sequence)",
                "foreignkey(owner,item,item_revision)referencesrevisions(owner,item,revision)",
            ][..],
        ),
    ] {
        let schema: String = connection
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name=?1",
                params![table],
                |row| row.get(0),
            )
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let compact = schema
            .chars()
            .filter(|character| !character.is_ascii_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();
        if constraints
            .iter()
            .any(|constraint| !compact.contains(constraint))
        {
            return Err(PipeBrokerFault::Unavailable);
        }
    }
    if has_file_entry_mutation_receipts {
        let schema: String = connection
            .query_row(
                "SELECT sql FROM sqlite_master \
                 WHERE type='table' AND name='file_entry_mutation_receipts'",
                [],
                |row| row.get(0),
            )
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        let compact = schema
            .chars()
            .filter(|character| !character.is_ascii_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();
        if !compact.contains("primarykey(owner,request_id)") || !compact.contains("withoutrowid") {
            return Err(PipeBrokerFault::Unavailable);
        }
    }
    let mut foreign_keys = connection
        .prepare("PRAGMA foreign_key_check")
        .map_err(|_| PipeBrokerFault::Unavailable)?;
    if foreign_keys
        .query([])
        .map_err(|_| PipeBrokerFault::Unavailable)?
        .next()
        .map_err(|_| PipeBrokerFault::Unavailable)?
        .is_some()
    {
        return Err(PipeBrokerFault::Unavailable);
    }
    Ok(())
}

fn ensure_windows_ozmafs_capacity(
    transaction: &rusqlite::Transaction<'_>,
    owner: &str,
    item: &str,
    additional_payload_bytes: u64,
    adding_revision: bool,
    database_path: Option<&Path>,
    additional_receipt_payload_bytes: u64,
    logical_payload_limit: u64,
) -> Result<(), PipeBrokerFault> {
    let item_exists: bool = transaction
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM heads WHERE owner=?1 AND item=?2)",
            params![owner, item],
            |row| row.get(0),
        )
        .map_err(|_| PipeBrokerFault::Unavailable)?;
    let item_count: u64 = transaction
        .query_row("SELECT count(*) FROM heads", [], |row| row.get(0))
        .map_err(|_| PipeBrokerFault::Unavailable)?;
    let owner_item_count: u64 = transaction
        .query_row(
            "SELECT count(*) FROM heads WHERE owner=?1",
            params![owner],
            |row| row.get(0),
        )
        .map_err(|_| PipeBrokerFault::Unavailable)?;
    let revision_count: u64 = transaction
        .query_row("SELECT count(*) FROM revisions", [], |row| row.get(0))
        .map_err(|_| PipeBrokerFault::Unavailable)?;
    let owner_revision_count: u64 = transaction
        .query_row(
            "SELECT count(*) FROM revisions WHERE owner=?1",
            params![owner],
            |row| row.get(0),
        )
        .map_err(|_| PipeBrokerFault::Unavailable)?;
    let stored_payload: u64 = transaction
        .query_row(
            "SELECT COALESCE((SELECT sum(length(payload)) FROM revisions),0) + \
                    COALESCE((SELECT sum(payload_bytes) FROM receipts),0)",
            [],
            |row| row.get(0),
        )
        .map_err(|_| PipeBrokerFault::Unavailable)?;
    let owner_stored_payload: u64 = transaction
        .query_row(
            "SELECT COALESCE((SELECT sum(length(payload)) FROM revisions WHERE owner=?1),0) + \
                    COALESCE((SELECT sum(payload_bytes) FROM receipts WHERE owner=?1),0)",
            params![owner],
            |row| row.get(0),
        )
        .map_err(|_| PipeBrokerFault::Unavailable)?;
    let page_count: u64 = transaction
        .query_row("PRAGMA page_count", [], |row| row.get(0))
        .map_err(|_| PipeBrokerFault::Unavailable)?;
    let page_size: u64 = transaction
        .query_row("PRAGMA page_size", [], |row| row.get(0))
        .map_err(|_| PipeBrokerFault::Unavailable)?;
    let mut physical_database_bytes = 0u64;
    if let Some(path) = database_path {
        for suffix in ["", "-wal", "-shm"] {
            let mut name = path.as_os_str().to_os_string();
            name.push(suffix);
            if let Ok(metadata) = fs::metadata(Path::new(&name)) {
                physical_database_bytes = physical_database_bytes.saturating_add(metadata.len());
            }
        }
    }
    let database_bytes = page_count
        .saturating_mul(page_size)
        .max(physical_database_bytes);
    if (adding_revision && revision_count >= WINDOWS_OZMAFS_MAX_REVISIONS)
        || (adding_revision && owner_revision_count >= WINDOWS_OZMAFS_MAX_REVISIONS)
        || (!item_exists && item_count >= WINDOWS_OZMAFS_MAX_ITEMS)
        || (!item_exists && owner_item_count >= WINDOWS_OZMAFS_MAX_ITEMS)
        || stored_payload
            .saturating_add(additional_payload_bytes)
            .saturating_add(additional_receipt_payload_bytes)
            > logical_payload_limit
        || owner_stored_payload
            .saturating_add(additional_payload_bytes)
            .saturating_add(additional_receipt_payload_bytes)
            > logical_payload_limit
        || database_bytes
            .saturating_add(additional_payload_bytes)
            .saturating_add(page_size.saturating_mul(4))
            > WINDOWS_OZMAFS_MAX_STORE_BYTES
    {
        return Err(PipeBrokerFault::ResourceExhausted);
    }
    Ok(())
}

fn validate_development_item_id(value: &str) -> Result<(), PipeBrokerFault> {
    if value.is_empty()
        || value.len() > 128
        || value
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        Err(PipeBrokerFault::InvalidRequest)
    } else {
        Ok(())
    }
}

fn validate_development_entry_page(limit: usize) -> Result<(), PipeBrokerFault> {
    if (1..=MAX_FILE_ENTRY_PAGE).contains(&limit) {
        Ok(())
    } else {
        Err(PipeBrokerFault::InvalidRequest)
    }
}

fn validate_development_entry_path(path: &str) -> Result<(), PipeBrokerFault> {
    if path.len() > 4096
        || path == "/"
        || !path.starts_with('/')
        || path
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b'\\')
        || path[1..].split('/').any(|component| {
            component.is_empty() || component == "." || component == ".." || component.len() > 255
        })
    {
        return Err(PipeBrokerFault::InvalidRequest);
    }
    Ok(())
}

fn parse_development_entry_change_kind(
    value: &str,
) -> Result<FileEntryChangeKind, PipeBrokerFault> {
    match value {
        "created" => Ok(FileEntryChangeKind::Created),
        "moved" => Ok(FileEntryChangeKind::Moved),
        "replaced" => Ok(FileEntryChangeKind::Replaced),
        _ => Err(PipeBrokerFault::Unavailable),
    }
}

/// Builds a target-neutral WorkloadGet provider from an already authorized
/// Windows session. Implementations must bind returned state to the complete
/// session and `authenticated_peer()`; an absent peer binding must fail
/// closed. The request contains only an opaque workload ID.
pub trait WindowsWorkloadGetProviderFactory: Send {
    fn for_authorized_session(
        &self,
        session: &AuthorizedWindowsSession,
    ) -> Box<dyn WorkloadGetProvider>;
}

/// Builds the three WorkloadGet/Submit/Stop providers from the same trusted
/// Windows host manager. Each provider is created only after the canonical
/// request, operation grant, capability grant, and typed body have passed
/// validation. The factory must bind state to the complete authorized session
/// and its authenticated pipe peer.
pub trait WindowsWorkloadLifecycleProviderFactory: Send {
    fn clone_box(&self) -> Box<dyn WindowsWorkloadLifecycleProviderFactory>;

    fn get_provider_for_authorized_session(
        &self,
        session: &AuthorizedWindowsSession,
    ) -> Box<dyn WorkloadGetProvider>;

    fn submit_provider_for_authorized_session(
        &self,
        session: &AuthorizedWindowsSession,
    ) -> Box<dyn WorkloadSubmitProvider>;

    fn stop_provider_for_authorized_session(
        &self,
        session: &AuthorizedWindowsSession,
    ) -> Box<dyn WorkloadStopProvider>;

    /// Stop host-owned workload execution before the runtime bridge is dropped.
    /// Factories without managed processes may keep the default no-op.
    fn shutdown(&self, _deadline: Instant) -> Result<(), String> {
        Ok(())
    }
}

impl<B, F> ConcurrentCanonicalRuntimeBridge for CoreServicesRuntimeBridge<B, F>
where
    CoreServicesRuntimeBridge<B, F>: CanonicalRuntimeBridge + Send,
{
    fn clone_workload_lifecycle_factory(
        &self,
    ) -> Option<Box<dyn WindowsWorkloadLifecycleProviderFactory>> {
        CoreServicesRuntimeBridge::clone_workload_lifecycle_factory(self)
    }
}

struct BoxedWorkloadGetProvider(Box<dyn WorkloadGetProvider>);

impl WorkloadGetProvider for BoxedWorkloadGetProvider {
    fn get(
        &mut self,
        session: &AppSessionContext,
        workload_id: &str,
    ) -> Result<WorkloadGetResponse, PipeBrokerFault> {
        self.0.get(session, workload_id)
    }
}

struct BoxedWorkloadSubmitProvider(Box<dyn WorkloadSubmitProvider>);

impl WorkloadSubmitProvider for BoxedWorkloadSubmitProvider {
    fn submit(
        &mut self,
        session: &AppSessionContext,
        request_id: &str,
        request: &WorkloadSubmitRequest,
    ) -> Result<WorkloadMutationResponse, PipeBrokerFault> {
        self.0.submit(session, request_id, request)
    }
}

struct BoxedWorkloadStopProvider(Box<dyn WorkloadStopProvider>);

impl WorkloadStopProvider for BoxedWorkloadStopProvider {
    fn stop(
        &mut self,
        session: &AppSessionContext,
        request_id: &str,
        request: &WorkloadStopRequest,
    ) -> Result<WorkloadMutationResponse, PipeBrokerFault> {
        self.0.stop(session, request_id, request)
    }
}

/// Development-only, host-owned `dashboard-self` observation. The factory
/// has no process-selection input: each request is tied to the signed session
/// record and to the pipe peer binding captured by the host. This fixture
/// reports observed state only; it does not launch or contain a process.
#[derive(Clone)]
pub struct DevelopmentWindowsSelfWorkloadGetProviderFactory {
    expected_session: Option<AppSessionContext>,
    response: Option<WorkloadGetResponse>,
    provider_calls: Arc<AtomicU64>,
    factory_calls: Arc<AtomicU64>,
}

impl DevelopmentWindowsSelfWorkloadGetProviderFactory {
    pub fn new(expected_session: AppSessionContext) -> Result<Self, PipeBrokerFault> {
        expected_session
            .validate_contract()
            .map_err(|_| PipeBrokerFault::InvalidRequest)?;
        let response = development_self_workload_response(&expected_session)?;
        Ok(Self {
            expected_session: Some(expected_session),
            response: Some(response),
            provider_calls: Arc::new(AtomicU64::new(0)),
            factory_calls: Arc::new(AtomicU64::new(0)),
        })
    }

    #[cfg(feature = "scm-test-failpoints")]
    pub fn for_scm_dashboard_session() -> Self {
        Self {
            expected_session: None,
            response: None,
            provider_calls: Arc::new(AtomicU64::new(0)),
            factory_calls: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn provider_calls(&self) -> u64 {
        self.provider_calls.load(Ordering::Relaxed)
    }

    pub fn factory_calls(&self) -> u64 {
        self.factory_calls.load(Ordering::Relaxed)
    }
}

struct BoundDevelopmentWindowsSelfWorkloadGetProvider {
    expected_session: AppSessionContext,
    peer: Option<WindowsPeerIdentity>,
    response: WorkloadGetResponse,
    provider_calls: Arc<AtomicU64>,
}

impl WorkloadGetProvider for BoundDevelopmentWindowsSelfWorkloadGetProvider {
    fn get(
        &mut self,
        session: &AppSessionContext,
        workload_id: &str,
    ) -> Result<WorkloadGetResponse, PipeBrokerFault> {
        self.provider_calls.fetch_add(1, Ordering::Relaxed);
        if workload_id != "dashboard-self" || session != &self.expected_session {
            // Match Core's owner masking: foreign and absent records share
            // NotFound and reveal no workload existence.
            return Err(PipeBrokerFault::NotFound);
        }
        let peer = self.peer.as_ref().ok_or(PipeBrokerFault::Denied)?;
        let process = verify_live_authenticated_peer(peer)?;
        if session.artifact_sha256.as_deref()
            != Some(self.response.desired.artifact_digest.as_str())
            || unsafe { WaitForSingleObject(process.0, 0) } != WAIT_TIMEOUT
        {
            return Err(PipeBrokerFault::Denied);
        }
        Ok(self.response.clone())
    }
}

impl WindowsWorkloadGetProviderFactory for DevelopmentWindowsSelfWorkloadGetProviderFactory {
    fn for_authorized_session(
        &self,
        session: &AuthorizedWindowsSession,
    ) -> Box<dyn WorkloadGetProvider> {
        self.factory_calls.fetch_add(1, Ordering::Relaxed);
        let expected_session = self.expected_session.clone().or_else(|| {
            session
                .context
                .settings
                .as_ref()
                .filter(|scope| scope.app_id == "org.ozma.core-dashboard-cli")
                .map(|_| session.context.clone())
        });
        let response = self.response.clone().or_else(|| {
            expected_session
                .as_ref()
                .and_then(|context| development_self_workload_response(context).ok())
        });
        let (Some(expected_session), Some(response)) = (expected_session, response) else {
            return Box::new(DeniedWorkloadGetProvider);
        };
        Box::new(BoundDevelopmentWindowsSelfWorkloadGetProvider {
            expected_session,
            peer: session.authenticated_peer().cloned(),
            response,
            provider_calls: self.provider_calls.clone(),
        })
    }
}

struct DeniedWorkloadGetProvider;

impl WorkloadGetProvider for DeniedWorkloadGetProvider {
    fn get(
        &mut self,
        _session: &AppSessionContext,
        _workload_id: &str,
    ) -> Result<WorkloadGetResponse, PipeBrokerFault> {
        Err(PipeBrokerFault::Denied)
    }
}

fn development_self_workload_response(
    expected_session: &AppSessionContext,
) -> Result<WorkloadGetResponse, PipeBrokerFault> {
    expected_session
        .validate_contract()
        .map_err(|_| PipeBrokerFault::InvalidRequest)?;
    let artifact_digest = expected_session
        .artifact_sha256
        .as_ref()
        .filter(|value| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .cloned()
        .ok_or(PipeBrokerFault::Denied)?;
    Ok(WorkloadGetResponse {
        store_revision: 1,
        desired: WorkloadGetDesired {
            id: "dashboard-self".to_owned(),
            revision: 1,
            backend: WorkloadBackend::NativeProcess,
            phase: WorkloadDesiredPhase::Running,
            artifact_digest,
            requirements: WorkloadRequirements {
                version: 1,
                require_hard: BTreeSet::<WorkloadCapability>::new(),
            },
            admission_reservation_id: None,
        },
        observed: WorkloadGetObserved {
            phase: WorkloadObservedPhase::Running,
            applied_revision: Some(1),
            failure: None,
        },
    })
}

/// Windows bridge to the target-neutral Core service composition. It starts
/// with host-authorized session state, converts the Named Pipe operation into
/// the shared request contract, and dispatches Core's settings and health
/// handlers plus explicitly injected file-entry and WorkloadGet providers.
/// Without those providers the corresponding routes remain fail-closed; other
/// Core operations remain unsupported until implemented here.
pub struct CoreServicesRuntimeBridge<B, F = UnavailableFileEntryReadProvider> {
    settings: B,
    health: HealthSnapshot,
    file_entries: F,
    windows_logs: Option<Box<dyn WindowsLogBackend>>,
    workload_get_factory: Option<Box<dyn WindowsWorkloadGetProviderFactory>>,
    workload_lifecycle_factory: Option<Box<dyn WindowsWorkloadLifecycleProviderFactory>>,
    _state_root_locks: Vec<SqliteStateRootLock>,
    simulated_status: Option<SimulatedStatusRoute>,
}

#[derive(Clone)]
struct SimulatedStatusRoute {
    snapshot: StatusSnapshot,
    max_age_ms: u64,
}

struct SimulatedWindowsStatusPolicy {
    profile: String,
}

impl CoreStatusReadPolicy for SimulatedWindowsStatusPolicy {
    fn selected_profile(&self, _session: &AppSessionContext) -> Result<String, PipeBrokerFault> {
        Ok(self.profile.clone())
    }

    fn now_ms(&self, _session: &AppSessionContext) -> Result<u64, PipeBrokerFault> {
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| PipeBrokerFault::Unavailable)?;
        u64::try_from(elapsed.as_millis()).map_err(|_| PipeBrokerFault::Unavailable)
    }
}

/// Prevents another cooperating Core composition from opening SQLite stores
/// in the same state directories while this composition is alive. The handle
/// is opened with no sharing, so Windows also prevents replacement of the
/// lock file while held. This coordinates cooperating service processes; it
/// cannot stop an administrator or same-identity process that ignores it.
struct SqliteStateRootLock {
    _handle: File,
}

impl SqliteStateRootLock {
    fn acquire_for_database_paths(paths: &[&Path]) -> Result<Vec<Self>, CoreServicesOpenError> {
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

        let mut roots = paths
            .iter()
            .map(|path| {
                path.parent()
                    .map(Path::to_path_buf)
                    .ok_or(CoreServicesOpenError::StateRootLocked)
            })
            .collect::<Result<Vec<_>, _>>()?;
        roots.sort_by_key(|path| path.to_string_lossy().to_ascii_lowercase());
        roots.dedup_by(|left, right| workload_process::same_windows_path(left, right));

        let mut locks = Vec::with_capacity(roots.len());
        for root in roots {
            let lock_path = root.join(".ozmaos-state.lock");
            validate_settings_database_path(&lock_path, true)
                .map_err(|_| CoreServicesOpenError::StateRootLocked)?;
            let handle = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&lock_path)
                .map_err(|_| CoreServicesOpenError::StateRootLocked)?;
            let metadata = handle
                .metadata()
                .map_err(|_| CoreServicesOpenError::StateRootLocked)?;
            if !metadata.is_file()
                || metadata.file_attributes()
                    & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                    != 0
            {
                return Err(CoreServicesOpenError::StateRootLocked);
            }
            validate_windows_object_security(
                &lock_path,
                &process_user_sid(unsafe { GetCurrentProcess() })
                    .map_err(|_| CoreServicesOpenError::StateRootLocked)?,
                false,
            )
            .map_err(|_| CoreServicesOpenError::StateRootLocked)?;
            locks.push(Self { _handle: handle });
        }
        Ok(locks)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreServicesOpenError {
    MissingTrustedLaunchRoot,
    StateRootLocked,
    SharedSettingsAndWorkloadDatabase,
    SharedSettingsAndOzmaFsDatabase,
    SharedWorkloadAndOzmaFsDatabase,
    Settings(PrivateSettingsBackendError),
    WorkloadJournal(PipeBrokerFault),
    OzmaFs(PipeBrokerFault),
}

impl<B> CoreServicesRuntimeBridge<B, UnavailableFileEntryReadProvider> {
    pub fn new(settings: B, health: HealthSnapshot) -> Self {
        Self {
            settings,
            health,
            file_entries: UnavailableFileEntryReadProvider,
            windows_logs: None,
            workload_get_factory: None,
            workload_lifecycle_factory: None,
            _state_root_locks: Vec::new(),
            simulated_status: None,
        }
    }
}

impl<B, F> CoreServicesRuntimeBridge<B, F> {
    fn clone_workload_lifecycle_factory(
        &self,
    ) -> Option<Box<dyn WindowsWorkloadLifecycleProviderFactory>> {
        self.workload_lifecycle_factory
            .as_ref()
            .map(|factory| factory.clone_box())
    }

    /// Construct the bridge with an explicitly selected read-only file-entry
    /// provider. The provider and settings database are separate dependencies.
    pub fn with_file_entry_read_provider(
        settings: B,
        health: HealthSnapshot,
        file_entries: F,
    ) -> Self {
        Self {
            settings,
            health,
            file_entries,
            windows_logs: None,
            workload_get_factory: None,
            workload_lifecycle_factory: None,
            _state_root_locks: Vec::new(),
            simulated_status: None,
        }
    }

    /// Inject a host-owned WorkloadGet provider factory. The factory receives
    /// only authority-approved Windows session state; it must fail closed if
    /// `authenticated_peer()` is absent or stale. Without a factory the Core
    /// WorkloadGet route remains unavailable.
    pub fn with_workload_get_provider_factory<T>(mut self, factory: T) -> Self
    where
        T: WindowsWorkloadGetProviderFactory + 'static,
    {
        self.workload_get_factory = Some(Box::new(factory));
        self
    }

    /// Install the synthetic, observed-only Dashboard self-workload source
    /// for the isolated Windows SCM integration fixture. Not present in
    /// ordinary service builds.
    #[cfg(feature = "scm-test-failpoints")]
    pub fn with_scm_test_dashboard_self_workload_get(mut self) -> Self {
        self.workload_get_factory = Some(Box::new(
            DevelopmentWindowsSelfWorkloadGetProviderFactory::for_scm_dashboard_session(),
        ));
        self
    }

    /// Install a host-owned log backend. Log operations remain explicitly
    /// unavailable when no backend is selected.
    pub fn with_windows_log_backend<T: WindowsLogBackend + 'static>(mut self, backend: T) -> Self {
        self.windows_logs = Some(Box::new(backend));
        self
    }

    /// Install an explicitly synthetic StatusRead snapshot for development
    /// fixtures. The default bridge leaves StatusRead unavailable.
    pub fn with_simulated_status_source(
        mut self,
        snapshot: StatusSnapshot,
        max_age_ms: u64,
    ) -> Result<Self, PipeBrokerFault> {
        if snapshot.generation == 0
            || snapshot.sequence == 0
            || snapshot.captured_at_ms == 0
            || max_age_ms == 0
        {
            return Err(PipeBrokerFault::InvalidRequest);
        }
        self.simulated_status = Some(SimulatedStatusRoute {
            snapshot,
            max_age_ms,
        });
        Ok(self)
    }

    /// Install the optional host-owned process lifecycle provider factory.
    /// Its artifact launch registry is separate from the signed pipe-client
    /// catalog, and requests cannot provide process-selection fields.
    pub fn with_workload_lifecycle_provider_factory<T>(mut self, factory: T) -> Self
    where
        T: WindowsWorkloadLifecycleProviderFactory + 'static,
    {
        self.workload_lifecycle_factory = Some(Box::new(factory));
        self
    }

    /// Drain the host-owned workload provider while its factory and journal
    /// are still alive. The deadline is absolute and shared by every provider.
    pub fn shutdown_workloads(&self, deadline: Instant) -> Result<(), String> {
        match self.workload_lifecycle_factory.as_ref() {
            Some(factory) => factory.shutdown(deadline),
            None => Ok(()),
        }
    }
}

impl CoreServicesRuntimeBridge<SqlitePrivateSettingsBackend, UnavailableFileEntryReadProvider> {
    pub fn open_sqlite(
        database_path: impl AsRef<Path>,
        health: HealthSnapshot,
    ) -> Result<Self, PrivateSettingsBackendError> {
        SqlitePrivateSettingsBackend::open(database_path).map(|settings| Self {
            settings,
            health,
            file_entries: UnavailableFileEntryReadProvider,
            windows_logs: None,
            workload_get_factory: None,
            workload_lifecycle_factory: None,
            _state_root_locks: Vec::new(),
            simulated_status: None,
        })
    }

    /// Open one Windows Core composition with durable settings and workload
    /// state. The paths are trusted service configuration, and the workload
    /// registry must carry a previously validated TrustedLaunchRoot. Each
    /// database gets its own writer guard and must be stored at a different
    /// path. The returned bridge is ready for
    /// `serve_core_runtime_listener_until` with the host's authenticated
    /// catalog authority and pipe security policy.
    pub fn open_sqlite_with_native_workloads(
        settings_database_path: impl AsRef<Path>,
        workload_database_path: impl AsRef<Path>,
        health: HealthSnapshot,
        registry: NativeProcessLaunchRegistry,
    ) -> Result<Self, CoreServicesOpenError> {
        if !registry.has_trusted_root() {
            return Err(CoreServicesOpenError::MissingTrustedLaunchRoot);
        }
        if workload_process::same_windows_path(
            settings_database_path.as_ref(),
            workload_database_path.as_ref(),
        ) {
            return Err(CoreServicesOpenError::SharedSettingsAndWorkloadDatabase);
        }
        let manager = WindowsWorkloadProcessManager::open_sqlite(workload_database_path, registry)
            .map_err(CoreServicesOpenError::WorkloadJournal)?;
        let bridge = Self::open_sqlite(settings_database_path, health)
            .map_err(CoreServicesOpenError::Settings)?;
        Ok(bridge.with_workload_lifecycle_provider_factory(manager))
    }
}

impl<F: FileEntryReadProvider> CoreServicesRuntimeBridge<SqlitePrivateSettingsBackend, F> {
    pub fn open_sqlite_with_file_entry_read_provider(
        database_path: impl AsRef<Path>,
        health: HealthSnapshot,
        file_entries: F,
    ) -> Result<Self, PrivateSettingsBackendError> {
        SqlitePrivateSettingsBackend::open(database_path).map(|settings| Self {
            settings,
            health,
            file_entries,
            windows_logs: None,
            workload_get_factory: None,
            workload_lifecycle_factory: None,
            _state_root_locks: Vec::new(),
            simulated_status: None,
        })
    }
}

impl CoreServicesRuntimeBridge<SqlitePrivateSettingsBackend, SqliteFileEntryReadProvider> {
    /// Apply a deliberately small logical byte quota for the installed SCM
    /// integration fixture. This host-private seam is compiled only with the
    /// debug-only SCM failpoint feature; normal services retain the fixed
    /// production limit and public SDK contracts.
    #[cfg(feature = "scm-test-failpoints")]
    pub fn with_scm_test_ozmafs_logical_payload_limit(
        mut self,
        limit_bytes: u64,
    ) -> Result<Self, PipeBrokerFault> {
        if limit_bytes == 0 || limit_bytes > WINDOWS_OZMAFS_MAX_STORE_BYTES {
            return Err(PipeBrokerFault::InvalidRequest);
        }
        self.file_entries.logical_payload_limit = limit_bytes;
        Ok(self)
    }

    /// Override the Windows file-entry quotas only for the debug-only SCM
    /// capacity fixture. Normal services use the fixed provider limits.
    #[cfg(feature = "scm-test-failpoints")]
    pub fn with_scm_test_ozmafs_file_entry_limits(
        mut self,
        owner_entries: u64,
        global_entries: u64,
        owner_changes: u64,
        global_changes: u64,
    ) -> Result<Self, PipeBrokerFault> {
        if !cfg!(debug_assertions)
            || owner_entries == 0
            || global_entries == 0
            || owner_entries > global_entries
            || global_entries > WINDOWS_OZMAFS_MAX_FILE_ENTRIES
            || owner_changes == 0
            || global_changes == 0
            || owner_changes > global_changes
            || global_changes > WINDOWS_OZMAFS_MAX_FILE_ENTRY_CHANGES
        {
            return Err(PipeBrokerFault::InvalidRequest);
        }
        self.file_entries.file_entry_owner_limit = owner_entries;
        self.file_entries.file_entry_global_limit = global_entries;
        self.file_entries.file_entry_change_owner_limit = owner_changes;
        self.file_entries.file_entry_change_global_limit = global_changes;
        Ok(self)
    }

    /// Open one shared durable OzmaFS database for item Get/Put and
    /// file-entry reads, separate from the private settings database.
    pub fn open_sqlite_with_ozmafs(
        settings_database_path: impl AsRef<Path>,
        ozmafs_database_path: impl AsRef<Path>,
        health: HealthSnapshot,
    ) -> Result<Self, CoreServicesOpenError> {
        if workload_process::same_windows_path(
            settings_database_path.as_ref(),
            ozmafs_database_path.as_ref(),
        ) {
            return Err(CoreServicesOpenError::SharedSettingsAndWorkloadDatabase);
        }
        let settings = SqlitePrivateSettingsBackend::open(settings_database_path)
            .map_err(CoreServicesOpenError::Settings)?;
        let file_entries = SqliteFileEntryReadProvider::open(ozmafs_database_path)
            .map_err(CoreServicesOpenError::OzmaFs)?;
        Ok(Self::with_file_entry_read_provider(
            settings,
            health,
            file_entries,
        ))
    }

    /// Compose durable settings, OzmaFS and native-workload state from three
    /// independently selected private databases. Every file must pass the
    /// same Windows path and ACL preflight used by its provider.
    pub fn open_sqlite_with_native_workloads_and_ozmafs(
        settings_database_path: impl AsRef<Path>,
        ozmafs_database_path: impl AsRef<Path>,
        workload_database_path: impl AsRef<Path>,
        health: HealthSnapshot,
        registry: NativeProcessLaunchRegistry,
    ) -> Result<Self, CoreServicesOpenError> {
        if !registry.has_trusted_root() {
            return Err(CoreServicesOpenError::MissingTrustedLaunchRoot);
        }
        let settings_path = settings_database_path.as_ref();
        let ozmafs_path = ozmafs_database_path.as_ref();
        let workload_path = workload_database_path.as_ref();
        if workload_process::same_windows_path(settings_path, ozmafs_path) {
            return Err(CoreServicesOpenError::SharedSettingsAndOzmaFsDatabase);
        }
        if workload_process::same_windows_path(settings_path, workload_path) {
            return Err(CoreServicesOpenError::SharedSettingsAndWorkloadDatabase);
        }
        if workload_process::same_windows_path(ozmafs_path, workload_path) {
            return Err(CoreServicesOpenError::SharedWorkloadAndOzmaFsDatabase);
        }
        let state_root_locks = SqliteStateRootLock::acquire_for_database_paths(&[
            settings_path,
            ozmafs_path,
            workload_path,
        ])?;
        let settings = SqlitePrivateSettingsBackend::open(settings_path)
            .map_err(CoreServicesOpenError::Settings)?;
        let file_entries = SqliteFileEntryReadProvider::open(ozmafs_path)
            .map_err(CoreServicesOpenError::OzmaFs)?;
        let manager = WindowsWorkloadProcessManager::open_sqlite(workload_path, registry)
            .map_err(CoreServicesOpenError::WorkloadJournal)?;
        let mut bridge = Self::with_file_entry_read_provider(settings, health, file_entries)
            .with_workload_lifecycle_provider_factory(manager);
        bridge._state_root_locks = state_root_locks;
        Ok(bridge)
    }
}

impl<
        B: PrivateSettingsBackend,
        F: FileEntryReadProvider
            + FileEntryMutationProvider
            + ItemStoreProvider
            + ItemCommittedFeedProvider
            + Clone
            + 'static,
    > CanonicalRuntimeBridge for CoreServicesRuntimeBridge<B, F>
{
    type RuntimeContext = AuthorizedWindowsSession;
    type BrokerRequest = (AuthorizedRequestContext<AppSessionContext>, BrokerRequest);

    fn context_for(
        &mut self,
        session: &AuthorizedWindowsSession,
    ) -> Result<Self::RuntimeContext, PipeBrokerFault> {
        session.validate().map_err(|_| PipeBrokerFault::Denied)?;
        Ok(session.clone())
    }

    fn request_for(
        &mut self,
        session: &Self::RuntimeContext,
        request_id: &str,
        operation: u32,
        payload: &Value,
        deadline: Instant,
    ) -> Result<Self::BrokerRequest, PipeBrokerFault> {
        if Instant::now() >= deadline {
            return Err(PipeBrokerFault::Unavailable);
        }
        let request = PipeRequestFrame {
            request_id: request_id.to_owned(),
            operation,
            payload: payload.clone(),
        }
        .canonical_request(session)?;
        let granted_operations = session_broker_operations(session);
        let context = AuthorizedRequestContext::authorize(
            session.context.clone(),
            &request,
            granted_operations,
            session.granted_capabilities.iter().cloned(),
        )?;
        Ok((context, request))
    }

    fn dispatch(
        &mut self,
        session: &Self::RuntimeContext,
        request: &Self::BrokerRequest,
        deadline: Instant,
    ) -> Result<Value, PipeBrokerFault> {
        if Instant::now() >= deadline {
            return Err(PipeBrokerFault::Unavailable);
        }
        if matches!(
            request.1.operation,
            Operation::OzmaLogAppend
                | Operation::OzmaLogAppendSequenced
                | Operation::OzmaLogHead
                | Operation::OzmaLogTail
                | Operation::OzmaLogExport
        ) {
            if let Some(backend) = self.windows_logs.as_deref_mut() {
                let result =
                    windows_logs::dispatch_windows_log(session, &request.0, &request.1, backend);
                if Instant::now() >= deadline {
                    return Err(PipeBrokerFault::Unavailable);
                }
                return result;
            }
            windows_logs::authorize_windows_log_request(&request.0, &request.1)?;
            return Err(PipeBrokerFault::Unavailable);
        }
        let mut services = CoreRuntimeServices::new(
            WindowsSettingsProvider(&mut self.settings),
            self.health.clone(),
        )
        .with_file_entry_read_provider(self.file_entries.clone())
        .with_file_entry_mutation_provider(self.file_entries.clone())
        .with_item_store_provider(self.file_entries.clone())
        .with_item_committed_feed_provider(self.file_entries.clone());
        if let Some(route) = &self.simulated_status {
            services = services.with_status_route(
                SimulatedWindowsStatusPolicy {
                    profile: route.snapshot.profile.clone(),
                },
                SimulatedStatusProvider::new(route.snapshot.clone()),
                route.max_age_ms,
            )?;
        }
        if request.1.operation == Operation::WorkloadGet {
            request.0.authorize_request(&request.1)?;
            if !request.0.capability_grants().iter().any(|grant| {
                grant == ozmaos_core_runtime_services::workload_get::WORKLOAD_GET_CAPABILITY
            }) {
                return Err(PipeBrokerFault::Denied);
            }
            // Reject request-selected process fields before even binding a
            // provider instance to the authenticated peer.
            let body: WorkloadGetRequest = serde_json::from_value(request.1.payload.0.clone())
                .map_err(|_| PipeBrokerFault::InvalidRequest)?;
            ozmaos_core_runtime_services::validate_workload_id(&body.workload_id)?;
            #[cfg(feature = "scm-test-failpoints")]
            let scm_dashboard_self = body.workload_id == "dashboard-self"
                && self.workload_get_factory.is_some()
                && session
                    .context
                    .settings
                    .as_ref()
                    .is_some_and(|scope| scope.app_id == "org.ozma.core-dashboard-cli");
            #[cfg(not(feature = "scm-test-failpoints"))]
            let scm_dashboard_self = false;
            if scm_dashboard_self {
                let factory = self.workload_get_factory.as_ref().expect("checked above");
                let provider = BoxedWorkloadGetProvider(factory.for_authorized_session(session));
                services = services.with_workload_get_provider(provider);
            } else if let Some(factory) = self.workload_lifecycle_factory.as_ref() {
                let provider =
                    BoxedWorkloadGetProvider(factory.get_provider_for_authorized_session(session));
                services = services.with_workload_get_provider(provider);
            } else if let Some(factory) = self.workload_get_factory.as_ref() {
                request.0.authorize_request(&request.1)?;
                if !request.0.capability_grants().iter().any(|grant| {
                    grant == ozmaos_core_runtime_services::workload_get::WORKLOAD_GET_CAPABILITY
                }) {
                    return Err(PipeBrokerFault::Denied);
                }
                let body: WorkloadGetRequest = serde_json::from_value(request.1.payload.0.clone())
                    .map_err(|_| PipeBrokerFault::InvalidRequest)?;
                ozmaos_core_runtime_services::validate_workload_id(&body.workload_id)?;
                let provider = BoxedWorkloadGetProvider(factory.for_authorized_session(session));
                services = services.with_workload_get_provider(provider);
            }
        } else if request.1.operation == Operation::WorkloadSubmit {
            if let Some(factory) = self.workload_lifecycle_factory.as_ref() {
                request.0.authorize_request(&request.1)?;
                require_workload_capability(
                    &request.0,
                    ozmaos_core_runtime_services::WORKLOAD_SUBMIT_CAPABILITY,
                )?;
                let body: WorkloadSubmitRequest =
                    serde_json::from_value(request.1.payload.0.clone())
                        .map_err(|_| PipeBrokerFault::InvalidRequest)?;
                ozmaos_core_runtime_services::validate_workload_id(&body.workload_id)?;
                validate_workload_digest(&body.artifact_digest)?;
                let provider = BoxedWorkloadSubmitProvider(
                    factory.submit_provider_for_authorized_session(session),
                );
                services = services.with_workload_submit_provider(provider);
            }
        } else if request.1.operation == Operation::WorkloadStop {
            if let Some(factory) = self.workload_lifecycle_factory.as_ref() {
                request.0.authorize_request(&request.1)?;
                require_workload_capability(
                    &request.0,
                    ozmaos_core_runtime_services::WORKLOAD_STOP_CAPABILITY,
                )?;
                let body: WorkloadStopRequest = serde_json::from_value(request.1.payload.0.clone())
                    .map_err(|_| PipeBrokerFault::InvalidRequest)?;
                ozmaos_core_runtime_services::validate_workload_id(&body.workload_id)?;
                if body.expected_workload_revision == 0 {
                    return Err(PipeBrokerFault::InvalidRequest);
                }
                let provider = BoxedWorkloadStopProvider(
                    factory.stop_provider_for_authorized_session(session),
                );
                services = services.with_workload_stop_provider(provider);
            }
        }
        let value = services.handle(&request.0, &request.1)?;
        if Instant::now() >= deadline {
            return Err(PipeBrokerFault::Unavailable);
        }
        Ok(value)
    }
}

fn dispatch_concurrent_workload_request(
    factory: &dyn WindowsWorkloadLifecycleProviderFactory,
    session: &AuthorizedWindowsSession,
    request_id: &str,
    operation: u32,
    payload: &Value,
    deadline: Instant,
) -> Result<Value, PipeBrokerFault> {
    if Instant::now() >= deadline {
        return Err(PipeBrokerFault::Unavailable);
    }
    let (context, request) = authorized_settings_request(session, request_id, operation, payload)?;
    context.authorize_request(&request)?;
    let result = match request.operation {
        Operation::WorkloadGet => {
            require_workload_capability(
                &context,
                ozmaos_core_runtime_services::workload_get::WORKLOAD_GET_CAPABILITY,
            )?;
            let body: WorkloadGetRequest = serde_json::from_value(request.payload.0.clone())
                .map_err(|_| PipeBrokerFault::InvalidRequest)?;
            ozmaos_core_runtime_services::validate_workload_id(&body.workload_id)?;
            let provider =
                BoxedWorkloadGetProvider(factory.get_provider_for_authorized_session(session));
            CoreWorkloadGetHandler::new(provider).handle(&context, &request)
        }
        Operation::WorkloadSubmit => {
            require_workload_capability(
                &context,
                ozmaos_core_runtime_services::WORKLOAD_SUBMIT_CAPABILITY,
            )?;
            let body: WorkloadSubmitRequest = serde_json::from_value(request.payload.0.clone())
                .map_err(|_| PipeBrokerFault::InvalidRequest)?;
            ozmaos_core_runtime_services::validate_workload_id(&body.workload_id)?;
            validate_workload_digest(&body.artifact_digest)?;
            let provider = BoxedWorkloadSubmitProvider(
                factory.submit_provider_for_authorized_session(session),
            );
            CoreWorkloadSubmitHandler::new(provider).handle(&context, &request)
        }
        Operation::WorkloadStop => {
            require_workload_capability(
                &context,
                ozmaos_core_runtime_services::WORKLOAD_STOP_CAPABILITY,
            )?;
            let body: WorkloadStopRequest = serde_json::from_value(request.payload.0.clone())
                .map_err(|_| PipeBrokerFault::InvalidRequest)?;
            ozmaos_core_runtime_services::validate_workload_id(&body.workload_id)?;
            if body.expected_workload_revision == 0 {
                return Err(PipeBrokerFault::InvalidRequest);
            }
            let provider =
                BoxedWorkloadStopProvider(factory.stop_provider_for_authorized_session(session));
            CoreWorkloadStopHandler::new(provider).handle(&context, &request)
        }
        _ => return Err(PipeBrokerFault::Unsupported),
    }?;
    if Instant::now() >= deadline {
        return Err(PipeBrokerFault::Unavailable);
    }
    Ok(result)
}

fn require_workload_capability(
    context: &AuthorizedRequestContext<AppSessionContext>,
    capability: &str,
) -> Result<(), PipeBrokerFault> {
    if context
        .capability_grants()
        .iter()
        .any(|grant| grant == capability)
    {
        Ok(())
    } else {
        Err(PipeBrokerFault::Denied)
    }
}

fn validate_workload_digest(value: &str) -> Result<(), PipeBrokerFault> {
    if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(PipeBrokerFault::InvalidRequest)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerError {
    InvalidPipeName,
    InvalidPipeTimeout,
    InvalidServiceSecurityDescriptor,
    PipeCreationFailed,
    PipeConnectFailed,
    PipeIo(PipeExchangeError),
}

#[derive(Debug, Clone, PartialEq)]
pub struct PipeRequestFrame {
    pub request_id: String,
    pub operation: u32,
    pub payload: Value,
}

impl PipeRequestFrame {
    /// Convert a validated Windows ABI frame into Core's shared broker
    /// request contract while retaining the authorized session boundary.
    pub fn canonical_request(
        &self,
        session: &AuthorizedWindowsSession,
    ) -> Result<BrokerRequest, PipeBrokerFault> {
        session.validate().map_err(|_| PipeBrokerFault::Denied)?;
        let operation =
            operation_from_pipe_code(self.operation).ok_or(PipeBrokerFault::Unsupported)?;
        let operation_granted = session.allowed_operations.contains(&self.operation)
            || (matches!(self.operation, 44 | 45) && session.allowed_operations.contains(&20));
        if !operation_granted
            || (matches!(operation, Operation::SettingsGet | Operation::SettingsPut)
                && !session
                    .granted_capabilities
                    .contains(PRIVATE_SETTINGS_CAPABILITY))
            || (matches!(
                operation,
                Operation::OzmaFsCommittedFeed
                    | Operation::OzmaFsEntryLookup
                    | Operation::OzmaFsEntryFeed
                    | Operation::OzmaFsEntrySnapshot
            ) && !session
                .granted_capabilities
                .contains(OZMAFS_READ_CAPABILITY))
            || (matches!(
                operation,
                Operation::OzmaFsEntryCreate | Operation::OzmaFsEntryMove
            ) && !session
                .granted_capabilities
                .contains(ozmaos_core_runtime_services::ITEM_PUT_CAPABILITY))
            || (operation == Operation::WorkloadGet
                && !session
                    .granted_capabilities
                    .contains(ozmaos_core_runtime_services::workload_get::WORKLOAD_GET_CAPABILITY))
            || (operation == Operation::WorkloadSubmit
                && !session
                    .granted_capabilities
                    .contains(ozmaos_core_runtime_services::WORKLOAD_SUBMIT_CAPABILITY))
            || (operation == Operation::WorkloadStop
                && !session
                    .granted_capabilities
                    .contains(ozmaos_core_runtime_services::WORKLOAD_STOP_CAPABILITY))
            || (matches!(
                operation,
                Operation::OzmaLogAppend
                    | Operation::OzmaLogAppendSequenced
                    | Operation::OzmaLogHead
            ) && !session
                .granted_capabilities
                .contains(windows_logs::LOG_APPEND_CAPABILITY))
            || (matches!(operation, Operation::OzmaLogTail | Operation::OzmaLogExport)
                && !session
                    .granted_capabilities
                    .contains(windows_logs::LOG_READ_CAPABILITY))
        {
            return Err(PipeBrokerFault::Denied);
        }
        let request = BrokerRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: self.request_id.clone(),
            operation,
            payload: StrictJson(self.payload.clone()),
        };
        request.validate()?;
        Ok(request)
    }
}

fn session_broker_operations(session: &AuthorizedWindowsSession) -> Vec<Operation> {
    let mut operations = session
        .allowed_operations
        .iter()
        .filter_map(|operation| operation_from_pipe_code(*operation))
        .collect::<Vec<_>>();
    if session.allowed_operations.contains(&20)
        && session
            .granted_capabilities
            .contains(windows_logs::LOG_APPEND_CAPABILITY)
    {
        for operation in [Operation::OzmaLogAppendSequenced, Operation::OzmaLogHead] {
            if !operations.contains(&operation) {
                operations.push(operation);
            }
        }
    }
    operations
}

fn operation_from_pipe_code(code: u32) -> Option<Operation> {
    Some(match code {
        1 => Operation::Health,
        2 => Operation::WorkloadSubmit,
        3 => Operation::WorkloadGet,
        4 => Operation::WorkloadStop,
        5 => Operation::SettingsGet,
        6 => Operation::SettingsPut,
        7 => Operation::OzmaFsGet,
        8 => Operation::OzmaFsPut,
        9 => Operation::OzmaFsOpen,
        10 => Operation::OzmaFsRead,
        11 => Operation::OzmaFsRenew,
        12 => Operation::OzmaFsRelease,
        13 => Operation::OzmaFsSnapshot,
        14 => Operation::OzmaFsCommittedFeed,
        15 => Operation::OzmaFsIndexQuery,
        16 => Operation::OzmaFsObserve,
        17 => Operation::OzmaFsWarm,
        18 => Operation::OzmaFsResidencyRead,
        19 => Operation::OzmaFsResidencyRelease,
        20 => Operation::OzmaLogAppend,
        21 => Operation::OzmaLogTail,
        22 => Operation::OzmaLogExport,
        23 => Operation::OzmaFsSessionOpen,
        24 => Operation::OzmaFsSessionJoin,
        25 => Operation::OzmaFsSessionPropose,
        26 => Operation::OzmaFsSessionObserve,
        27 => Operation::OzmaFsSessionRevoke,
        28 => Operation::OzmaFsSessionClose,
        29 => Operation::OzmaFsSessionObservePayloads,
        30 => Operation::StatusRead,
        31 => Operation::MappingBootstrap,
        32 => Operation::OzmaFsResidencyRenew,
        33 => Operation::OzmaFsHttpOpen,
        34 => Operation::OzmaFsHttpSearch,
        35 => Operation::OzmaFsEntryLookup,
        36 => Operation::OzmaFsEntryFeed,
        37 => Operation::OzmaFsEntrySnapshot,
        46 => Operation::OzmaFsEntryCreate,
        47 => Operation::OzmaFsEntryMove,
        44 => Operation::OzmaLogAppendSequenced,
        45 => Operation::OzmaLogHead,
        _ => return None,
    })
}

#[cfg(test)]
mod broker_contract_bridge_tests {
    use super::*;
    use ozmaos_session_contracts::{ManifestSettingsLimits, SessionSettingsScope};
    use serde_json::json;

    fn authorized(capability: bool, operations: &[u32]) -> AuthorizedWindowsSession {
        AuthorizedWindowsSession {
            context: AppSessionContext {
                app_instance: "app-instance-wire".into(),
                session: "session-wire".into(),
                owner: "owner-wire".into(),
                artifact_sha256: None,
                session_log_limits: None,
                settings: Some(SessionSettingsScope {
                    app_id: "org.ozma.wire-app".into(),
                    namespace: "org.ozma.wire-app.private".into(),
                    limits: ManifestSettingsLimits {
                        max_value_bytes: 64,
                        max_total_bytes: Some(256),
                    },
                    instance_continuity_authorized: false,
                }),
            },
            granted_capabilities: if capability {
                BTreeSet::from([PRIVATE_SETTINGS_CAPABILITY.to_owned()])
            } else {
                BTreeSet::new()
            },
            allowed_operations: operations.iter().copied().collect(),
            allowed_workload_artifact_digests: BTreeSet::new(),
            validated_peer: None,
        }
    }

    #[test]
    fn named_pipe_settings_frame_becomes_shared_core_request_with_grants_intact() {
        let session = authorized(true, &[5]);
        let frame = PipeRequestFrame {
            request_id: "a".repeat(64),
            operation: 5,
            payload: json!({"key":"theme"}),
        };
        let request = frame.canonical_request(&session).unwrap();
        assert_eq!(request.protocol_version, PROTOCOL_VERSION);
        assert_eq!(request.operation, Operation::SettingsGet);
        assert_eq!(request.payload, StrictJson(json!({"key":"theme"})));
    }

    #[test]
    fn windows_settings_context_carries_all_known_operation_and_capability_grants() {
        let mut session = authorized(true, &[5, 6, 30, 31]);
        session
            .granted_capabilities
            .insert("org.ozma.status.read".into());
        let request_id = "d".repeat(64);
        let payload = json!({"key":"theme"});
        let (context, request) =
            authorized_settings_request(&session, &request_id, 5, &payload).unwrap();

        assert_eq!(
            context.operation_grants(),
            &[
                Operation::SettingsGet,
                Operation::SettingsPut,
                Operation::StatusRead,
                Operation::MappingBootstrap,
            ]
        );
        assert_eq!(
            context.capability_grants(),
            &[
                PRIVATE_SETTINGS_CAPABILITY.to_owned(),
                "org.ozma.status.read".to_owned(),
            ]
        );
        assert_eq!(context.authorize_request(&request), Ok(()));
    }

    #[test]
    fn canonical_request_conversion_denies_missing_operation_or_capability() {
        let frame = PipeRequestFrame {
            request_id: "b".repeat(64),
            operation: 5,
            payload: json!({"key":"theme"}),
        };
        assert_eq!(
            frame.canonical_request(&authorized(true, &[])),
            Err(PipeBrokerFault::Denied)
        );
        assert_eq!(
            frame.canonical_request(&authorized(false, &[5])),
            Err(PipeBrokerFault::Denied)
        );
    }

    #[test]
    fn legacy_append_catalog_grant_authorizes_sequenced_append_and_head_only() {
        let mut session = authorized(false, &[20]);
        session
            .granted_capabilities
            .insert(windows_logs::LOG_APPEND_CAPABILITY.to_owned());
        session.context.session_log_limits = Some(ozmaos_session_contracts::SessionLogLimits {
            max_record_bytes: 4096,
            max_records_per_minute: 10,
            max_total_bytes_per_minute: 8192,
        });

        for (code, expected_operation, payload) in [
            (
                44,
                Operation::OzmaLogAppendSequenced,
                json!({
                    "stream":"events",
                    "expected_previous_sequence":0,
                    "payload":[1,2]
                }),
            ),
            (45, Operation::OzmaLogHead, json!({"stream":"events"})),
        ] {
            let frame = PipeRequestFrame {
                request_id: "f".repeat(64),
                operation: code,
                payload,
            };
            assert_eq!(
                frame.canonical_request(&session).unwrap().operation,
                expected_operation
            );
        }
        let log_read = PipeRequestFrame {
            request_id: "g".repeat(64),
            operation: 21,
            payload: json!({"stream":"events","after_sequence":0,"limit":4}),
        };
        assert_eq!(
            log_read.canonical_request(&session),
            Err(PipeBrokerFault::Denied)
        );
    }

    #[test]
    fn canonical_request_conversion_maps_other_core_operation_and_rejects_unknown_code() {
        let session = authorized(false, &[31]);
        let frame = PipeRequestFrame {
            request_id: "c".repeat(64),
            operation: 31,
            payload: json!({"descriptor":true}),
        };
        assert_eq!(
            frame.canonical_request(&session).unwrap().operation,
            Operation::MappingBootstrap
        );
        let mut unknown = frame;
        unknown.operation = 99;
        assert_eq!(
            unknown.canonical_request(&session),
            Err(PipeBrokerFault::Unsupported)
        );
    }

    #[test]
    fn entry_operations_require_read_capability_and_preserve_the_cursor_request() {
        let lookup = PipeRequestFrame {
            request_id: "e".repeat(64),
            operation: 35,
            payload: json!({"path":"/docs/readme.md"}),
        };
        let feed_payload = json!({
            "cursor":{"owner":"owner-wire","watermark":7,"after_sequence":12},
            "limit":8
        });
        let feed = PipeRequestFrame {
            request_id: "f".repeat(64),
            operation: 36,
            payload: feed_payload.clone(),
        };
        assert_eq!(
            lookup.canonical_request(&authorized(false, &[35])),
            Err(PipeBrokerFault::Denied)
        );
        assert_eq!(
            feed.canonical_request(&authorized(true, &[])),
            Err(PipeBrokerFault::Denied)
        );

        let mut session = authorized(false, &[35, 36, 37]);
        session
            .granted_capabilities
            .insert(OZMAFS_READ_CAPABILITY.to_owned());
        assert_eq!(
            lookup.canonical_request(&session).unwrap().operation,
            Operation::OzmaFsEntryLookup
        );
        let request = feed.canonical_request(&session).unwrap();
        assert_eq!(request.operation, Operation::OzmaFsEntryFeed);
        assert_eq!(request.payload, StrictJson(feed_payload));
        let snapshot = PipeRequestFrame {
            operation: 37,
            ..feed
        };
        assert_eq!(
            snapshot.canonical_request(&session).unwrap().operation,
            Operation::OzmaFsEntrySnapshot
        );

        let create = PipeRequestFrame {
            request_id: "1".repeat(64),
            operation: 46,
            payload: json!({"item":"item-a","path":"/docs/a","replace":false}),
        };
        let mut write_session = authorized(false, &[46, 47]);
        assert_eq!(
            create.canonical_request(&write_session),
            Err(PipeBrokerFault::Denied)
        );
        write_session
            .granted_capabilities
            .insert(ozmaos_core_runtime_services::ITEM_PUT_CAPABILITY.to_owned());
        assert_eq!(
            create.canonical_request(&write_session).unwrap().operation,
            Operation::OzmaFsEntryCreate
        );
        let move_frame = PipeRequestFrame {
            request_id: "2".repeat(64),
            operation: 47,
            payload: json!({"from":"/docs/a","to":"/docs/b","replace":false}),
        };
        assert_eq!(
            move_frame
                .canonical_request(&write_session)
                .unwrap()
                .operation,
            Operation::OzmaFsEntryMove
        );
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum PipeOperation {
    Health,
    WorkloadSubmit,
    WorkloadGet,
    WorkloadStop,
    SettingsGet,
    SettingsPut,
    OzmaFsGet,
    OzmaFsPut,
    OzmaFsOpen,
    OzmaFsRead,
    OzmaFsRenew,
    OzmaFsRelease,
    OzmaFsSnapshot,
    OzmaFsCommittedFeed,
    OzmaFsIndexQuery,
    OzmaFsObserve,
    OzmaFsWarm,
    OzmaFsResidencyRead,
    OzmaFsResidencyRelease,
    OzmaFsResidencyRenew,
    OzmaFsHttpOpen,
    OzmaFsHttpSearch,
    OzmaFsEntryLookup,
    OzmaFsEntryFeed,
    OzmaFsEntrySnapshot,
    OzmaFsEntryCreate,
    OzmaFsEntryMove,
    OzmaLogAppend,
    OzmaLogAppendSequenced,
    OzmaLogHead,
    OzmaLogTail,
    OzmaLogExport,
    OzmaFsSessionOpen,
    OzmaFsSessionJoin,
    OzmaFsSessionPropose,
    OzmaFsSessionObserve,
    OzmaFsSessionObservePayloads,
    StatusRead,
    MappingBootstrap,
    OzmaFsSessionRevoke,
    OzmaFsSessionClose,
}

impl PipeOperation {
    const fn code(self) -> u32 {
        match self {
            Self::Health => 1,
            Self::WorkloadSubmit => 2,
            Self::WorkloadGet => 3,
            Self::WorkloadStop => 4,
            Self::SettingsGet => 5,
            Self::SettingsPut => 6,
            Self::OzmaFsGet => 7,
            Self::OzmaFsPut => 8,
            Self::OzmaFsOpen => 9,
            Self::OzmaFsRead => 10,
            Self::OzmaFsRenew => 11,
            Self::OzmaFsRelease => 12,
            Self::OzmaFsSnapshot => 13,
            Self::OzmaFsCommittedFeed => 14,
            Self::OzmaFsIndexQuery => 15,
            Self::OzmaFsObserve => 16,
            Self::OzmaFsWarm => 17,
            Self::OzmaFsResidencyRead => 18,
            Self::OzmaFsResidencyRelease => 19,
            Self::OzmaLogAppend => 20,
            Self::OzmaLogAppendSequenced => 44,
            Self::OzmaLogHead => 45,
            Self::OzmaLogTail => 21,
            Self::OzmaLogExport => 22,
            Self::OzmaFsSessionOpen => 23,
            Self::OzmaFsSessionJoin => 24,
            Self::OzmaFsSessionPropose => 25,
            Self::OzmaFsSessionObserve => 26,
            Self::OzmaFsSessionRevoke => 27,
            Self::OzmaFsSessionClose => 28,
            Self::OzmaFsSessionObservePayloads => 29,
            Self::StatusRead => 30,
            Self::MappingBootstrap => 31,
            Self::OzmaFsResidencyRenew => 32,
            Self::OzmaFsHttpOpen => 33,
            Self::OzmaFsHttpSearch => 34,
            Self::OzmaFsEntryLookup => 35,
            Self::OzmaFsEntryFeed => 36,
            Self::OzmaFsEntrySnapshot => 37,
            Self::OzmaFsEntryCreate => 46,
            Self::OzmaFsEntryMove => 47,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PipeRequestEnvelope {
    protocol_version: u16,
    request_id: String,
    operation: PipeOperation,
    payload: StrictJsonValue,
}

impl<'de> Deserialize<'de> for StrictJsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer
            .deserialize_any(StrictValueVisitor)
            .map(StrictJsonValue)
    }
}

struct StrictJsonValue(Value);

struct StrictValueVisitor;

impl<'de> de::Visitor<'de> for StrictValueVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(Value::String(value))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: de::SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element::<StrictJsonValue>()? {
            values.push(value.0);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A>(self, mut object: A) -> Result<Self::Value, A::Error>
    where
        A: de::MapAccess<'de>,
    {
        let mut values = Map::new();
        while let Some(key) = object.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(de::Error::custom("duplicate JSON object key"));
            }
            values.insert(key, object.next_value::<StrictJsonValue>()?.0);
        }
        Ok(Value::Object(values))
    }
}

#[derive(Serialize)]
struct PipeResponseEnvelope<'a> {
    protocol_version: u16,
    request_id: &'a str,
    result: Result<Value, PipeBrokerFault>,
}

struct BoundedResponseWriter {
    bytes: Vec<u8>,
    exceeded_limit: bool,
}

impl BoundedResponseWriter {
    fn new() -> Self {
        Self {
            bytes: Vec::with_capacity(MAX_BROKER_FRAME_BYTES),
            exceeded_limit: false,
        }
    }
}

impl Write for BoundedResponseWriter {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        let remaining = MAX_BROKER_FRAME_BYTES.saturating_sub(self.bytes.len());
        if input.len() > remaining {
            self.bytes.extend_from_slice(&input[..remaining]);
            self.exceeded_limit = true;
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "broker response exceeds frame limit",
            ));
        }
        self.bytes.extend_from_slice(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn decode_request_frame(frame: &[u8]) -> Result<PipeRequestFrame, PipeFrameError> {
    if frame.len() < 4 || frame.len() > MAX_BROKER_FRAME_BYTES + 4 {
        return Err(PipeFrameError::InvalidLength);
    }
    let length = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
    if length == 0 || length > MAX_BROKER_FRAME_BYTES || frame.len() != length + 4 {
        return Err(PipeFrameError::InvalidLength);
    }
    let request: PipeRequestEnvelope =
        serde_json::from_slice(&frame[4..]).map_err(|_| PipeFrameError::InvalidJson)?;
    if request.protocol_version != BROKER_PROTOCOL_VERSION {
        return Err(PipeFrameError::UnsupportedVersion);
    }
    let payload = request.payload.0;
    let canonical = serde_json::to_vec(&(request.operation, &payload))
        .map_err(|_| PipeFrameError::InvalidJson)?;
    let digest = Sha256::digest(canonical);
    let mut expected = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        write!(&mut expected, "{byte:02x}").map_err(|_| PipeFrameError::InvalidJson)?;
    }
    if request.request_id != expected {
        return Err(PipeFrameError::RequestIdMismatch);
    }
    Ok(PipeRequestFrame {
        request_id: request.request_id,
        operation: request.operation.code(),
        payload,
    })
}

fn encode_response_frame(
    request_id: &str,
    result: Result<Value, PipeBrokerFault>,
) -> Result<Vec<u8>, PipeFrameError> {
    let envelope = PipeResponseEnvelope {
        protocol_version: BROKER_PROTOCOL_VERSION,
        request_id,
        result,
    };
    let mut writer = BoundedResponseWriter::new();
    if serde_json::to_writer(&mut writer, &envelope).is_err() {
        return Err(if writer.exceeded_limit {
            PipeFrameError::ResponseTooLarge
        } else {
            PipeFrameError::InvalidJson
        });
    }
    let body = writer.bytes;
    if body.is_empty() {
        return Err(PipeFrameError::ResponseTooLarge);
    }
    let length = u32::try_from(body.len()).map_err(|_| PipeFrameError::ResponseTooLarge)?;
    let mut frame = Vec::with_capacity(body.len() + 4);
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

impl From<std::io::Error> for PipeExchangeError {
    fn from(error: std::io::Error) -> Self {
        if error.kind() == std::io::ErrorKind::TimedOut {
            Self::DeadlineExpired
        } else {
            Self::Io(error.raw_os_error().unwrap_or_default() as u32)
        }
    }
}

fn read_exact_until(
    pipe: HANDLE,
    output: &mut [u8],
    deadline: Instant,
) -> Result<(), PipeExchangeError> {
    let mut offset = 0;
    while offset < output.len() {
        let count = overlapped_transfer_until(
            pipe,
            false,
            output[offset..].as_mut_ptr(),
            output.len() - offset,
            deadline,
        )?;
        if count == 0 {
            return Err(PipeExchangeError::Io(0));
        }
        offset += count;
    }
    Ok(())
}

fn write_all_until(pipe: HANDLE, input: &[u8], deadline: Instant) -> Result<(), PipeExchangeError> {
    let mut offset = 0;
    while offset < input.len() {
        let count = overlapped_transfer_until(
            pipe,
            true,
            input[offset..].as_ptr().cast_mut(),
            input.len() - offset,
            deadline,
        )?;
        if count == 0 {
            return Err(PipeExchangeError::Io(0));
        }
        offset += count;
    }
    Ok(())
}

/// Keep the one-shot pipe connected until the client has consumed the reply
/// and closed, or until the exchange deadline. DisconnectNamedPipe discards
/// unread queued data, so dropping immediately after WriteFile can truncate a
/// response on a byte-mode pipe. Any extra client bytes are drained within the
/// same absolute deadline and a strict frame-size budget.
fn wait_for_client_close_or_deadline(
    pipe: HANDLE,
    deadline: Instant,
) -> Result<(), PipeExchangeError> {
    let mut drained = 0usize;
    let mut buffer = [0u8; 4096];
    while drained < MAX_BROKER_FRAME_BYTES {
        let len = buffer.len().min(MAX_BROKER_FRAME_BYTES - drained);
        match overlapped_transfer_until(pipe, false, buffer.as_mut_ptr(), len, deadline) {
            Ok(0) => return Ok(()),
            Ok(count) => drained = drained.saturating_add(count),
            Err(PipeExchangeError::Io(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED)) => {
                return Ok(())
            }
            Err(PipeExchangeError::DeadlineExpired) => {
                return Err(PipeExchangeError::DeadlineExpired)
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn overlapped_transfer_until(
    pipe: HANDLE,
    write: bool,
    buffer: *mut u8,
    len: usize,
    deadline: Instant,
) -> Result<usize, PipeExchangeError> {
    if len == 0 || len > u32::MAX as usize {
        return Err(PipeExchangeError::Io(ERROR_INVALID_PARAMETER));
    }
    remaining_wait_ms(deadline)?;
    let event = unsafe { CreateEventW(null_mut(), 1, 0, null_mut()) };
    if event.is_null() {
        return Err(PipeExchangeError::Io(unsafe { GetLastError() }));
    }
    let event = OwnedHandle(event);
    let mut overlapped: OVERLAPPED = unsafe { zeroed() };
    overlapped.hEvent = event.0;
    let started = unsafe {
        if write {
            WriteFile(
                pipe,
                buffer.cast_const(),
                len as u32,
                null_mut(),
                &mut overlapped,
            )
        } else {
            ReadFile(pipe, buffer, len as u32, null_mut(), &mut overlapped)
        }
    };
    if started != 0 {
        let mut transferred = 0_u32;
        if unsafe { GetOverlappedResult(pipe, &overlapped, &mut transferred, 0) } == 0 {
            return Err(PipeExchangeError::Io(unsafe { GetLastError() }));
        }
        return Ok(transferred as usize);
    }
    let error = unsafe { GetLastError() };
    if error != ERROR_IO_PENDING {
        return Err(PipeExchangeError::Io(error));
    }

    wait_overlapped_until(pipe, &overlapped, event.0, deadline)
}

fn wait_overlapped_until(
    pipe: HANDLE,
    overlapped: &OVERLAPPED,
    event: HANDLE,
    deadline: Instant,
) -> Result<usize, PipeExchangeError> {
    let wait_ms = match remaining_wait_ms(deadline) {
        Ok(value) => value,
        Err(error) => {
            let _ = cancel_and_drain(pipe, overlapped);
            return Err(error);
        }
    };
    let waited = unsafe { WaitForSingleObject(event, wait_ms) };
    if waited == WAIT_TIMEOUT {
        return strict_deadline_after_drain(cancel_and_drain(pipe, overlapped));
    }
    if waited != WAIT_OBJECT_0 {
        let error = unsafe { GetLastError() };
        let _ = cancel_and_drain(pipe, overlapped);
        return Err(PipeExchangeError::Io(error));
    }
    let mut transferred = 0_u32;
    if unsafe { GetOverlappedResult(pipe, overlapped, &mut transferred, 0) } == 0 {
        return Err(PipeExchangeError::Io(unsafe { GetLastError() }));
    }
    Ok(transferred as usize)
}

fn remaining_wait_ms(deadline: Instant) -> Result<u32, PipeExchangeError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(PipeExchangeError::DeadlineExpired);
    }
    let milliseconds = remaining.as_millis().saturating_add(1);
    Ok(milliseconds.min((u32::MAX - 1) as u128) as u32)
}

fn cancel_and_drain(pipe: HANDLE, overlapped: &OVERLAPPED) -> Result<usize, PipeExchangeError> {
    unsafe {
        CancelIoEx(pipe, overlapped);
        // bWait=TRUE keeps the OVERLAPPED and caller buffer alive until the
        // canceled operation has completed, including the completion race.
        let mut transferred = 0_u32;
        if GetOverlappedResult(pipe, overlapped, &mut transferred, 1) != 0 {
            return Ok(transferred as usize);
        }
        let error = GetLastError();
        if error == ERROR_OPERATION_ABORTED {
            Err(PipeExchangeError::DeadlineExpired)
        } else {
            Err(PipeExchangeError::Io(error))
        }
    }
}

fn strict_deadline_after_drain<T>(
    _drained: Result<T, PipeExchangeError>,
) -> Result<T, PipeExchangeError> {
    Err(PipeExchangeError::DeadlineExpired)
}

/// A listener's short accept poll may expire at the same instant that a client
/// connects. If ConnectNamedPipe completed before cancellation took effect,
/// retain the accepted connection and give its authenticated setup the normal
/// bounded exchange budget. This exception applies only to accept polling;
/// frame reads and writes keep strict absolute deadlines.
fn wait_pipe_connect_until(
    pipe: HANDLE,
    overlapped: &OVERLAPPED,
    event: HANDLE,
    deadline: Instant,
) -> Result<(), PipeExchangeError> {
    let wait_ms = match remaining_wait_ms(deadline) {
        Ok(value) => value,
        Err(_) => {
            return match cancel_and_drain(pipe, overlapped) {
                Ok(_) => Ok(()),
                Err(error) => Err(error),
            };
        }
    };
    let waited = unsafe { WaitForSingleObject(event, wait_ms) };
    if waited == WAIT_TIMEOUT {
        return match cancel_and_drain(pipe, overlapped) {
            Ok(_) => Ok(()),
            Err(error) => Err(error),
        };
    }
    if waited != WAIT_OBJECT_0 {
        let error = unsafe { GetLastError() };
        let _ = cancel_and_drain(pipe, overlapped);
        return Err(PipeExchangeError::Io(error));
    }
    let mut transferred = 0_u32;
    if unsafe { GetOverlappedResult(pipe, overlapped, &mut transferred, 0) } == 0 {
        return Err(PipeExchangeError::Io(unsafe { GetLastError() }));
    }
    Ok(())
}

/// Create a local named-pipe instance using an explicit service-selected DACL,
/// accept one client within the default 30-second deadline, and authorize it
/// before returning the connection. The trusted authority is synchronous and
/// cannot be preempted; if it returns after the deadline, the pipe is closed
/// and this call returns a timeout.
///
/// The helper rejects remote clients, requires the first instance, and does
/// not read pipe data. It never falls back to a default or permissive ACL.
pub fn create_and_accept_authorized_pipe<A: VerifiedCatalogSessionAuthority>(
    pipe_name: &str,
    security: &mut ServicePipeSecurity<'_>,
    authority: &A,
) -> Result<AuthorizedPipeConnection, HostBoundaryError> {
    create_and_accept_authorized_pipe_with_timeout(
        pipe_name,
        security,
        authority,
        DEFAULT_PIPE_TIMEOUT,
    )
}

/// Create, accept, and authorize one local pipe connection under `timeout`.
/// Windows requires the server to consume client I/O before impersonation, so
/// the helper reads only the first byte of the big-endian length prefix. For
/// the 64 KiB frame bound this byte must be zero; it is retained for the
/// authorized reader, which reads the remaining prefix and body only after
/// identity and session authority pass. A synchronous authority that outlives
/// the deadline is checked after it returns and its connection is discarded;
/// the authority is not preempted.
pub fn create_and_accept_authorized_pipe_with_timeout<A: VerifiedCatalogSessionAuthority>(
    pipe_name: &str,
    security: &mut ServicePipeSecurity<'_>,
    authority: &A,
    timeout: Duration,
) -> Result<AuthorizedPipeConnection, HostBoundaryError> {
    if timeout.is_zero() || timeout > MAX_PIPE_TIMEOUT {
        return Err(HostBoundaryError::InvalidPipeTimeout);
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or(HostBoundaryError::InvalidPipeTimeout)?;
    create_and_accept_authorized_pipe_with_deadlines(
        pipe_name, security, authority, deadline, deadline,
    )
}

fn create_and_accept_authorized_pipe_with_deadlines<A: VerifiedCatalogSessionAuthority>(
    pipe_name: &str,
    security: &mut ServicePipeSecurity<'_>,
    authority: &A,
    connect_deadline: Instant,
    connection_setup_deadline: Instant,
) -> Result<AuthorizedPipeConnection, HostBoundaryError> {
    create_and_accept_authorized_pipe_with_deadlines_and_ready(
        pipe_name,
        security,
        authority,
        connect_deadline,
        connection_setup_deadline,
        || {},
    )
}

fn create_and_accept_authorized_pipe_with_deadlines_and_ready<
    A: VerifiedCatalogSessionAuthority,
    R: FnMut(),
>(
    pipe_name: &str,
    security: &mut ServicePipeSecurity<'_>,
    authority: &A,
    connect_deadline: Instant,
    connection_setup_deadline: Instant,
    mut pipe_created: R,
) -> Result<AuthorizedPipeConnection, HostBoundaryError> {
    let wide_name = local_pipe_name(pipe_name)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: (security.descriptor as *mut SECURITY_DESCRIPTOR).cast(),
        bInheritHandle: 0,
    };
    let pipe = create_named_pipe_instance(&wide_name, &attributes, true, 1)?;
    pipe_created();

    connect_pipe_until(pipe.0, connect_deadline)?;
    let prefetched_length_high_byte = read_initial_frame_byte(pipe.0, connection_setup_deadline)?;
    if prefetched_length_high_byte != 0 {
        return Err(HostBoundaryError::InvalidInitialFrameByte);
    }

    let session = authorize_connected_pipe(pipe.0, authority)?;
    if Instant::now() >= connection_setup_deadline {
        return Err(HostBoundaryError::PipeAuthorizationTimeout);
    }
    Ok(AuthorizedPipeConnection {
        pipe,
        prefetched_length_high_byte,
        session,
    })
}

fn create_named_pipe_instance(
    wide_name: &[u16],
    attributes: &SECURITY_ATTRIBUTES,
    first_instance: bool,
    max_instances: u32,
) -> Result<OwnedPipeHandle, HostBoundaryError> {
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let pipe = unsafe {
        CreateNamedPipeW(
            wide_name.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            max_instances,
            MAX_PIPE_FRAME_BYTES,
            MAX_PIPE_FRAME_BYTES,
            0,
            attributes,
        )
    };
    if pipe.is_null() || pipe as isize == -1 {
        return Err(HostBoundaryError::PipeCreationFailed);
    }
    Ok(OwnedPipeHandle(pipe))
}

/// Consume only the high byte of the frame length before impersonation.
/// Remaining client bytes stay queued until the connection is authorized.
fn read_initial_frame_byte(pipe: HANDLE, deadline: Instant) -> Result<u8, HostBoundaryError> {
    let mut byte = [0_u8; 1];
    match overlapped_transfer_until(pipe, false, byte.as_mut_ptr(), byte.len(), deadline) {
        Ok(1) => Ok(byte[0]),
        Ok(_) => Err(HostBoundaryError::PipeConnectFailed),
        Err(PipeExchangeError::DeadlineExpired) => Err(HostBoundaryError::PipeInitialFrameTimeout),
        Err(PipeExchangeError::Io(_)) | Err(PipeExchangeError::Frame(_)) => {
            Err(HostBoundaryError::PipeConnectFailed)
        }
    }
}

/// Wait until the connected client has queued its first frame byte without
/// starting a cancellable overlapped read. Canceling a read at a polling
/// boundary could consume a byte in the completion race, so poll availability
/// first and read only once data is present.
fn read_initial_frame_byte_until_shutdown<S>(
    pipe: HANDLE,
    deadline: Instant,
    mut shutdown: S,
) -> Result<Option<u8>, HostBoundaryError>
where
    S: FnMut() -> bool,
{
    loop {
        if shutdown() {
            return Ok(None);
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(HostBoundaryError::PipeInitialFrameTimeout);
        }
        let mut available = 0_u32;
        if unsafe { PeekNamedPipe(pipe, null_mut(), 0, null_mut(), &mut available, null_mut()) }
            == 0
        {
            return Err(HostBoundaryError::PipeConnectFailed);
        }
        if available > 0 {
            return read_initial_frame_byte(pipe, deadline).map(Some);
        }
        thread::sleep(
            deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(10)),
        );
    }
}

/// Run a bounded sequential listener. Each accepted client is authorized by
/// the same injected authority, serves one request, and is then disconnected.
/// Shutdown is polled between clients and during the short accept polls. A
/// connection-level denial or timeout is discarded and the listener continues;
/// configuration and pipe-creation failures stop it.
pub fn serve_authorized_listener_until<A, S, F>(
    pipe_name: &str,
    security: &mut ServicePipeSecurity<'_>,
    authority: &A,
    deadline: Instant,
    shutdown: S,
    dispatch: F,
) -> Result<usize, ListenerError>
where
    A: VerifiedCatalogSessionAuthority,
    S: FnMut() -> bool,
    F: FnMut(
        &AuthorizedWindowsSession,
        &str,
        u32,
        &Value,
        Instant,
    ) -> Result<Value, PipeBrokerFault>,
{
    serve_authorized_listener_until_with_observer(
        pipe_name,
        security,
        authority,
        deadline,
        None,
        shutdown,
        dispatch,
        |_| {},
    )
}

fn serve_authorized_listener_until_with_observer<A, S, F, O>(
    pipe_name: &str,
    security: &mut ServicePipeSecurity<'_>,
    authority: &A,
    deadline: Instant,
    exchange_timeout: Option<Duration>,
    mut shutdown: S,
    mut dispatch: F,
    mut observe: O,
) -> Result<usize, ListenerError>
where
    A: VerifiedCatalogSessionAuthority,
    S: FnMut() -> bool,
    F: FnMut(
        &AuthorizedWindowsSession,
        &str,
        u32,
        &Value,
        Instant,
    ) -> Result<Value, PipeBrokerFault>,
    O: FnMut(&str),
{
    if exchange_timeout.is_some_and(|timeout| timeout.is_zero() || timeout > MAX_PIPE_TIMEOUT) {
        return Err(ListenerError::InvalidPipeTimeout);
    }
    let mut accepted = 0;
    while !shutdown() && Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let accept_timeout = remaining.min(LISTENER_ACCEPT_POLL);
        let connect_deadline = Instant::now()
            .checked_add(accept_timeout)
            .ok_or(ListenerError::InvalidPipeTimeout)?;
        let connection_setup_deadline = match exchange_timeout {
            Some(timeout) => Instant::now()
                .checked_add(timeout)
                .ok_or(ListenerError::InvalidPipeTimeout)?,
            None => deadline,
        };
        match create_and_accept_authorized_pipe_with_deadlines(
            pipe_name,
            security,
            authority,
            connect_deadline,
            connection_setup_deadline,
        ) {
            Ok(connection) => {
                accepted += 1;
                observe("client-authorized");
                let exchange_deadline = match exchange_timeout {
                    Some(timeout) => Instant::now()
                        .checked_add(timeout)
                        .ok_or(ListenerError::InvalidPipeTimeout)?,
                    None => deadline,
                };
                if let Err(error) =
                    connection.serve_one_request_until(exchange_deadline, &mut dispatch)
                {
                    if error == PipeExchangeError::DeadlineExpired {
                        observe("client-exchange-timeout");
                    } else {
                        observe(&format!("client-exchange-error:{error:?}"));
                    }
                }
            }
            Err(HostBoundaryError::PipeTimeout) => {
                observe("accept-timeout");
                continue;
            }
            Err(HostBoundaryError::PipeConnectTimeout) => {
                observe("accept-connect-timeout");
                continue;
            }
            Err(HostBoundaryError::PipeInitialFrameTimeout) => {
                observe("client-prefix-timeout");
                continue;
            }
            Err(HostBoundaryError::PipeAuthorizationTimeout) => {
                observe("client-authorization-timeout");
                continue;
            }
            Err(HostBoundaryError::AuthorityRejected) => {
                observe("authority-rejected");
                continue;
            }
            Err(
                error @ (HostBoundaryError::PeerPidUnavailable
                | HostBoundaryError::PeerProcessUnavailable
                | HostBoundaryError::PeerProcessExited
                | HostBoundaryError::PeerIdentityUnavailable
                | HostBoundaryError::ImpersonationUnavailable),
            ) => {
                observe(&format!("peer-identity-rejected:{error:?}"));
                continue;
            }
            Err(HostBoundaryError::InvalidInitialFrameByte) => {
                observe("client-frame-rejected");
                continue;
            }
            Err(HostBoundaryError::PipeConnectFailed) => {
                observe("pipe-connect-failed");
                continue;
            }
            Err(HostBoundaryError::InvalidPipeName) => return Err(ListenerError::InvalidPipeName),
            Err(HostBoundaryError::InvalidPipeTimeout) => {
                return Err(ListenerError::InvalidPipeTimeout)
            }
            Err(HostBoundaryError::InvalidServiceSecurityDescriptor) => {
                return Err(ListenerError::InvalidServiceSecurityDescriptor)
            }
            Err(HostBoundaryError::PipeCreationFailed) => {
                return Err(ListenerError::PipeCreationFailed)
            }
            Err(HostBoundaryError::InvalidPipeHandle) => {
                return Err(ListenerError::PipeConnectFailed)
            }
        }
    }
    Ok(accepted)
}

/// Serve the sequential listener through a canonical Core runtime bridge.
/// This keeps every accepted request on the same host-authorized session and
/// carries the original request ID and absolute deadline through context
/// creation, request construction, and dispatch.
pub fn serve_core_runtime_listener_until<A, S, B>(
    pipe_name: &str,
    security: &mut ServicePipeSecurity<'_>,
    authority: &A,
    deadline: Instant,
    shutdown: S,
    bridge: &mut B,
) -> Result<usize, ListenerError>
where
    A: VerifiedCatalogSessionAuthority,
    S: FnMut() -> bool,
    B: CanonicalRuntimeBridge,
{
    serve_core_runtime_listener_until_with_observer(
        pipe_name,
        security,
        authority,
        deadline,
        shutdown,
        bridge,
        |_| {},
    )
}

pub fn serve_core_runtime_listener_until_with_observer<A, S, B, O>(
    pipe_name: &str,
    security: &mut ServicePipeSecurity<'_>,
    authority: &A,
    deadline: Instant,
    shutdown: S,
    bridge: &mut B,
    observe: O,
) -> Result<usize, ListenerError>
where
    A: VerifiedCatalogSessionAuthority,
    S: FnMut() -> bool,
    B: CanonicalRuntimeBridge,
    O: FnMut(&str),
{
    let observer = RefCell::new(observe);
    serve_authorized_listener_until_with_observer(
        pipe_name,
        security,
        authority,
        deadline,
        None,
        shutdown,
        |session, request_id, operation, payload, request_deadline| {
            (observer.borrow_mut())(&format!("dispatch:start:operation={operation}"));
            let result = dispatch_core_runtime_bridge(
                bridge,
                session,
                request_id,
                operation,
                payload,
                request_deadline,
            );
            match &result {
                Ok(_) => (observer.borrow_mut())(&format!("dispatch:ready:operation={operation}")),
                Err(error) => (observer.borrow_mut())(&format!(
                    "dispatch:error:operation={operation}:{error:?}"
                )),
            }
            result
        },
        |stage| (observer.borrow_mut())(&format!("pipe-listener:{stage}")),
    )
}

/// Serve authorized requests with a bounded set of worker threads. Pipe
/// creation, peer identity capture, and catalog/session authorization remain
/// on the listener thread. Only an already-authorized connection is moved to a
/// worker. Workload lifecycle requests use an independent provider factory;
/// all other operations retain the canonical bridge's serialized path.
///
/// One idle instance remains open as the accept slot while workers run. The
/// first created instance uses `FILE_FLAG_FIRST_PIPE_INSTANCE`; every later
/// instance uses the same explicit DACL and remote-client rejection policy.
/// The idle slot is replaced immediately after it accepts a connection, so at
/// least one server-owned instance keeps the pipe name claimed for the entire
/// listener lifetime.
pub fn serve_core_runtime_listener_concurrent_until_with_exchange_timeout_and_observer<A, S, B, O>(
    pipe_name: &str,
    security: &mut ServicePipeSecurity<'_>,
    authority: &A,
    deadline: Instant,
    exchange_timeout: Duration,
    mut shutdown: S,
    bridge: &mut B,
    max_workers: usize,
    observe: O,
) -> Result<usize, ListenerError>
where
    A: VerifiedCatalogSessionAuthority,
    S: FnMut() -> bool,
    B: ConcurrentCanonicalRuntimeBridge,
    O: FnMut(&str) + Send,
{
    if exchange_timeout.is_zero() || exchange_timeout > MAX_PIPE_TIMEOUT {
        return Err(ListenerError::InvalidPipeTimeout);
    }
    if max_workers == 0 || max_workers > 254 {
        return Err(ListenerError::InvalidPipeTimeout);
    }

    let wide_name = local_pipe_name(pipe_name).map_err(|error| match error {
        HostBoundaryError::InvalidPipeName => ListenerError::InvalidPipeName,
        _ => ListenerError::PipeConnectFailed,
    })?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: (security.descriptor as *mut SECURITY_DESCRIPTOR).cast(),
        bInheritHandle: 0,
    };
    let max_instances = (max_workers + 1) as u32;
    let mut accept_slot = create_named_pipe_instance(&wide_name, &attributes, true, max_instances)
        .map_err(|error| match error {
            HostBoundaryError::InvalidServiceSecurityDescriptor => {
                ListenerError::InvalidServiceSecurityDescriptor
            }
            _ => ListenerError::PipeCreationFailed,
        })?;
    // Capture a cloneable manager factory before worker dispatch begins. A
    // slow non-workload bridge operation must not delay workload requests
    // while they try to clone the factory.
    let workload_factory = bridge.clone_workload_lifecycle_factory();
    let bridge = Mutex::new(bridge);
    let observer = Mutex::new(observe);
    let mut accepted = 0_usize;

    thread::scope(|scope| -> Result<(), ListenerError> {
        let mut workers: Vec<thread::ScopedJoinHandle<'_, ()>> = Vec::with_capacity(max_workers);
        loop {
            let mut index = 0;
            while index < workers.len() {
                if workers[index].is_finished() {
                    let worker = workers.swap_remove(index);
                    if worker.join().is_err() {
                        (observer.lock().unwrap_or_else(|e| e.into_inner()))("worker-panicked");
                    }
                } else {
                    index += 1;
                }
            }

            if shutdown() || Instant::now() >= deadline {
                break;
            }
            if workers.len() >= max_workers {
                thread::sleep(Duration::from_millis(10));
                continue;
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            let connect_deadline = Instant::now()
                .checked_add(remaining.min(LISTENER_ACCEPT_POLL))
                .ok_or(ListenerError::InvalidPipeTimeout)?;
            let accepted_pipe = match connect_pipe_until(accept_slot.0, connect_deadline) {
                Ok(()) => {
                    let connected = std::mem::replace(
                        &mut accept_slot,
                        create_named_pipe_instance(&wide_name, &attributes, false, max_instances)
                            .map_err(|_| ListenerError::PipeCreationFailed)?,
                    );
                    connected
                }
                Err(HostBoundaryError::PipeConnectTimeout) => {
                    // Cancel-and-drain leaves no outstanding OVERLAPPED use.
                    // Replacing the idle instance preserves an open server
                    // handle while avoiding reuse of the canceled instance.
                    let replacement =
                        create_named_pipe_instance(&wide_name, &attributes, false, max_instances)
                            .map_err(|_| ListenerError::PipeCreationFailed)?;
                    accept_slot = replacement;
                    (observer.lock().unwrap_or_else(|e| e.into_inner()))("accept-timeout");
                    continue;
                }
                Err(_) => return Err(ListenerError::PipeConnectFailed),
            };

            (observer.lock().unwrap_or_else(|e| e.into_inner()))("client-connected");

            let connection_setup_deadline = Instant::now()
                .checked_add(exchange_timeout)
                .ok_or(ListenerError::InvalidPipeTimeout)?;
            let prefetched_length_high_byte = match read_initial_frame_byte_until_shutdown(
                accepted_pipe.0,
                connection_setup_deadline,
                &mut shutdown,
            ) {
                Ok(Some(value)) if value == 0 => value,
                Ok(None) => {
                    (observer.lock().unwrap_or_else(|e| e.into_inner()))(
                        "shutdown-during-client-prefix",
                    );
                    break;
                }
                Ok(Some(_)) => {
                    (observer.lock().unwrap_or_else(|e| e.into_inner()))("client-frame-rejected");
                    continue;
                }
                Err(HostBoundaryError::PipeInitialFrameTimeout) => {
                    (observer.lock().unwrap_or_else(|e| e.into_inner()))("client-prefix-timeout");
                    continue;
                }
                Err(_) => {
                    (observer.lock().unwrap_or_else(|e| e.into_inner()))("client-prefix-error");
                    continue;
                }
            };
            let session = match authorize_connected_pipe(accepted_pipe.0, authority) {
                Ok(session) if Instant::now() < connection_setup_deadline => session,
                Ok(_) => {
                    (observer.lock().unwrap_or_else(|e| e.into_inner()))(
                        "client-authorization-timeout",
                    );
                    continue;
                }
                Err(HostBoundaryError::AuthorityRejected) => {
                    (observer.lock().unwrap_or_else(|e| e.into_inner()))("authority-rejected");
                    continue;
                }
                Err(error) => {
                    (observer.lock().unwrap_or_else(|e| e.into_inner()))(&format!(
                        "peer-identity-rejected:{error:?}"
                    ));
                    continue;
                }
            };

            accepted += 1;
            (observer.lock().unwrap_or_else(|e| e.into_inner()))("client-authorized");
            let connection = AuthorizedPipeConnection {
                pipe: accepted_pipe,
                prefetched_length_high_byte,
                session,
            };
            let exchange_deadline = Instant::now()
                .checked_add(exchange_timeout)
                .ok_or(ListenerError::InvalidPipeTimeout)?;
            let request_factory = workload_factory
                .as_deref()
                .map(WindowsWorkloadLifecycleProviderFactory::clone_box);
            let bridge_ref = &bridge;
            let observer_ref = &observer;
            workers.push(scope.spawn(move || {
                let exchange = connection.serve_one_request_until(
                    exchange_deadline,
                    |session, request_id, operation, payload, request_deadline| {
                        let is_workload = matches!(
                            operation_from_pipe_code(operation),
                            Some(
                                Operation::WorkloadGet
                                    | Operation::WorkloadSubmit
                                    | Operation::WorkloadStop
                            )
                        );
                        if is_workload {
                            if let Some(factory) = request_factory.as_deref() {
                                return dispatch_concurrent_workload_request(
                                    factory,
                                    session,
                                    request_id,
                                    operation,
                                    payload,
                                    request_deadline,
                                );
                            }
                        }
                        let mut bridge_guard =
                            bridge_ref.lock().unwrap_or_else(|error| error.into_inner());
                        dispatch_core_runtime_bridge(
                            &mut **bridge_guard,
                            session,
                            request_id,
                            operation,
                            payload,
                            request_deadline,
                        )
                    },
                );
                let stage = match exchange {
                    Ok(()) => "client-exchange-complete".to_owned(),
                    Err(PipeExchangeError::DeadlineExpired) => "client-exchange-timeout".to_owned(),
                    Err(error) => format!("client-exchange-error:{error:?}"),
                };
                (observer_ref
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()))(&stage);
            }));
        }

        // Stop admission first, then join every authorized request before
        // returning to service shutdown. The idle pipe is dropped after drain.
        for worker in workers {
            if worker.join().is_err() {
                (observer.lock().unwrap_or_else(|e| e.into_inner()))("worker-panicked");
            }
        }
        Ok(())
    })?;
    drop(accept_slot);
    Ok(accepted)
}

/// Serve the Core runtime bridge with a listener deadline for accept polling
/// and a separate bounded exchange timeout for each authorized request. This
/// lets callers poll shutdown frequently while giving synchronous provider
/// work the full exchange budget after a client connects.
pub fn serve_core_runtime_listener_until_with_exchange_timeout_and_observer<A, S, B, O>(
    pipe_name: &str,
    security: &mut ServicePipeSecurity<'_>,
    authority: &A,
    deadline: Instant,
    exchange_timeout: Duration,
    shutdown: S,
    bridge: &mut B,
    observe: O,
) -> Result<usize, ListenerError>
where
    A: VerifiedCatalogSessionAuthority,
    S: FnMut() -> bool,
    B: CanonicalRuntimeBridge,
    O: FnMut(&str),
{
    let observer = RefCell::new(observe);
    serve_authorized_listener_until_with_observer(
        pipe_name,
        security,
        authority,
        deadline,
        Some(exchange_timeout),
        shutdown,
        |session, request_id, operation, payload, request_deadline| {
            (observer.borrow_mut())(&format!("dispatch:start:operation={operation}"));
            let result = dispatch_core_runtime_bridge(
                bridge,
                session,
                request_id,
                operation,
                payload,
                request_deadline,
            );
            match &result {
                Ok(_) => (observer.borrow_mut())(&format!("dispatch:ready:operation={operation}")),
                Err(error) => (observer.borrow_mut())(&format!(
                    "dispatch:error:operation={operation}:{error:?}"
                )),
            }
            result
        },
        |stage| (observer.borrow_mut())(&format!("pipe-listener:{stage}")),
    )
}

fn connect_pipe_until(pipe: HANDLE, deadline: Instant) -> Result<(), HostBoundaryError> {
    let event = unsafe { CreateEventW(null_mut(), 1, 0, null_mut()) };
    if event.is_null() {
        return Err(HostBoundaryError::PipeConnectFailed);
    }
    let event = OwnedHandle(event);
    let mut overlapped: OVERLAPPED = unsafe { zeroed() };
    overlapped.hEvent = event.0;
    let connected = unsafe { ConnectNamedPipe(pipe, &mut overlapped) };
    if connected != 0 {
        return Ok(());
    }
    let error = unsafe { GetLastError() };
    if error == ERROR_PIPE_CONNECTED {
        return Ok(());
    }
    if error != ERROR_IO_PENDING {
        return Err(HostBoundaryError::PipeConnectFailed);
    }
    match wait_pipe_connect_until(pipe, &overlapped, event.0, deadline) {
        Ok(_) => Ok(()),
        Err(PipeExchangeError::DeadlineExpired) => Err(HostBoundaryError::PipeConnectTimeout),
        Err(_) => Err(HostBoundaryError::PipeConnectFailed),
    }
}

const MAX_PIPE_FRAME_BYTES: u32 = 64 * 1024;

fn local_pipe_name(name: &str) -> Result<Vec<u16>, HostBoundaryError> {
    const PREFIX: &str = r"\\.\pipe\";
    let Some(component) = name.strip_prefix(PREFIX) else {
        return Err(HostBoundaryError::InvalidPipeName);
    };
    if component.is_empty()
        || component.len() > 240
        || component.contains(['\\', '/', ':'])
        || name.contains('\0')
    {
        return Err(HostBoundaryError::InvalidPipeName);
    }
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    wide.push(0);
    Ok(wide)
}

/// Obtain the connected pipe client's OS identity, revert impersonation, and
/// ask the injected authority to mint an app context and grants.
///
/// The caller retains ownership of `pipe`. This method does not read any pipe
/// data, and does not call the authority until after `RevertToSelf` succeeds.
/// The authority must correlate the process ID and creation time with a
/// trusted host-owned launch record; the executable path and user SID are not
/// sufficient proof of app identity.
fn authorize_connected_pipe<A: VerifiedCatalogSessionAuthority>(
    pipe: HANDLE,
    authority: &A,
) -> Result<AuthorizedWindowsSession, HostBoundaryError> {
    if pipe.is_null() || pipe as isize == -1 {
        return Err(HostBoundaryError::InvalidPipeHandle);
    }

    let peer = peer_identity(pipe)?;
    let mut session = authority
        .authorize(&peer)
        .map_err(|_| HostBoundaryError::AuthorityRejected)?;
    // Preserve peer facts only after authority accepted their PID, creation
    // time, SID, and image-path binding to the host catalog record.
    session.validated_peer = Some(peer);
    session.validate()?;
    Ok(session)
}

/// Re-open the authenticated pipe client by PID and compare every identity
/// field against the binding captured after catalog authorization. The
/// process handle pins one process object, so PID reuse cannot satisfy the
/// creation-time check.
fn verify_live_authenticated_peer(
    binding: &WindowsPeerIdentity,
) -> Result<OwnedHandle, PipeBrokerFault> {
    if binding.process_id == 0
        || binding.process_created_filetime == 0
        || binding.token_user_sid.is_empty()
        || binding.executable_path.is_empty()
    {
        return Err(PipeBrokerFault::Denied);
    }
    let process = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
            0,
            binding.process_id,
        )
    };
    if process.is_null() {
        return Err(PipeBrokerFault::Denied);
    }
    let process = OwnedHandle(process);
    if unsafe { WaitForSingleObject(process.0, 0) } != WAIT_TIMEOUT
        || process_creation_time(process.0).map_err(|_| PipeBrokerFault::Denied)?
            != binding.process_created_filetime
        || process_user_sid(process.0).map_err(|_| PipeBrokerFault::Denied)?
            != binding.token_user_sid
        || process_image_path(process.0).map_err(|_| PipeBrokerFault::Denied)?
            != binding.executable_path
        || unsafe { WaitForSingleObject(process.0, 0) } != WAIT_TIMEOUT
    {
        return Err(PipeBrokerFault::Denied);
    }
    Ok(process)
}

fn peer_identity(pipe: HANDLE) -> Result<WindowsPeerIdentity, HostBoundaryError> {
    let mut process_id = 0_u32;
    if unsafe { GetNamedPipeClientProcessId(pipe, &mut process_id) } == 0 || process_id == 0 {
        return Err(HostBoundaryError::PeerPidUnavailable);
    }

    if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
        let error = unsafe { GetLastError() };
        #[cfg(test)]
        eprintln!("ImpersonateNamedPipeClient failed: Win32 error {error}");
        let _ = error;
        return Err(HostBoundaryError::ImpersonationUnavailable);
    }

    // Process-object access is checked against the effective thread token.
    // Query the caller's own process while impersonating that pipe client,
    // then always restore the service identity before catalog authorization.
    let identity = peer_identity_as_pipe_client(pipe, process_id);
    if unsafe { RevertToSelf() } == 0 {
        // Continuing under an un-reverted client identity could corrupt the
        // service security boundary; terminate rather than return to callers.
        std::process::abort();
    }
    identity
}

fn peer_identity_as_pipe_client(
    pipe: HANDLE,
    process_id: u32,
) -> Result<WindowsPeerIdentity, HostBoundaryError> {
    let mut thread_token = null_mut();
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut thread_token) } == 0 {
        return Err(HostBoundaryError::PeerIdentityUnavailable);
    }
    let thread_token = OwnedHandle(thread_token);
    let token_user_sid = token_sid(thread_token.0)?;

    let process = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
            0,
            process_id,
        )
    };
    if process.is_null() {
        return Err(HostBoundaryError::PeerProcessUnavailable);
    }
    let process = OwnedHandle(process);
    if unsafe { WaitForSingleObject(process.0, 0) } != WAIT_TIMEOUT {
        return Err(HostBoundaryError::PeerProcessExited);
    }

    let process_created_filetime = process_creation_time(process.0)?;
    let executable_path = process_image_path(process.0)?;
    if process_user_sid(process.0)? != token_user_sid {
        return Err(HostBoundaryError::PeerIdentityUnavailable);
    }

    let mut confirmed_pid = 0_u32;
    if unsafe { GetNamedPipeClientProcessId(pipe, &mut confirmed_pid) } == 0
        || confirmed_pid != process_id
        || unsafe { WaitForSingleObject(process.0, 0) } != WAIT_TIMEOUT
    {
        return Err(HostBoundaryError::PeerProcessExited);
    }

    Ok(WindowsPeerIdentity {
        process_id,
        process_created_filetime,
        token_user_sid,
        executable_path,
    })
}

fn process_creation_time(process: HANDLE) -> Result<u64, HostBoundaryError> {
    let mut created = unsafe { zeroed() };
    let mut exited = unsafe { zeroed() };
    let mut kernel = unsafe { zeroed() };
    let mut user = unsafe { zeroed() };
    if unsafe { GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) } == 0 {
        return Err(HostBoundaryError::PeerIdentityUnavailable);
    }
    Ok(((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64)
}

fn process_image_path(process: HANDLE) -> Result<OsString, HostBoundaryError> {
    let mut path = Vec::<u16>::new();
    path.try_reserve_exact(MAX_IMAGE_PATH_UNITS)
        .map_err(|_| HostBoundaryError::PeerIdentityUnavailable)?;
    path.resize(MAX_IMAGE_PATH_UNITS, 0);
    let mut length = path.len() as u32;
    if unsafe { QueryFullProcessImageNameW(process, 0, path.as_mut_ptr(), &mut length) } == 0
        || length == 0
        || length as usize > path.len()
    {
        return Err(HostBoundaryError::PeerIdentityUnavailable);
    }
    path.truncate(length as usize);
    Ok(OsString::from_wide(&path))
}

fn process_user_sid(process: HANDLE) -> Result<Vec<u8>, HostBoundaryError> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(HostBoundaryError::PeerIdentityUnavailable);
    }
    token_sid(OwnedHandle(token).0)
}

fn token_sid(token: HANDLE) -> Result<Vec<u8>, HostBoundaryError> {
    let mut required = 0_u32;
    let first = unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut required) };
    if first != 0 || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
        return Err(HostBoundaryError::PeerIdentityUnavailable);
    }
    let required = required as usize;
    if required < size_of::<TOKEN_USER>() || required > MAX_TOKEN_INFORMATION_BYTES {
        return Err(HostBoundaryError::PeerIdentityUnavailable);
    }

    let word_count = required
        .checked_add(size_of::<usize>() - 1)
        .ok_or(HostBoundaryError::PeerIdentityUnavailable)?
        / size_of::<usize>();
    let mut storage = Vec::<usize>::new();
    storage
        .try_reserve_exact(word_count)
        .map_err(|_| HostBoundaryError::PeerIdentityUnavailable)?;
    storage.resize(word_count, 0);
    let mut returned = 0_u32;
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            storage.as_mut_ptr().cast(),
            required as u32,
            &mut returned,
        )
    } == 0
    {
        return Err(HostBoundaryError::PeerIdentityUnavailable);
    }
    if (returned as usize) < size_of::<TOKEN_USER>() || (returned as usize) > required {
        return Err(HostBoundaryError::PeerIdentityUnavailable);
    }

    let token_user = unsafe { &*storage.as_ptr().cast::<TOKEN_USER>() };
    let sid = token_user.User.Sid;
    if sid.is_null() {
        return Err(HostBoundaryError::PeerIdentityUnavailable);
    }
    let sid_length = unsafe { GetLengthSid(sid) } as usize;
    if sid_length == 0 || sid_length > MAX_SID_BYTES {
        return Err(HostBoundaryError::PeerIdentityUnavailable);
    }
    let mut bytes = Vec::<u8>::new();
    bytes
        .try_reserve_exact(sid_length)
        .map_err(|_| HostBoundaryError::PeerIdentityUnavailable)?;
    bytes.resize(sid_length, 0);
    if unsafe { CopySid(sid_length as u32, bytes.as_mut_ptr().cast(), sid) } == 0 {
        return Err(HostBoundaryError::PeerIdentityUnavailable);
    }
    Ok(bytes)
}

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

struct OwnedPipeHandle(HANDLE);

// SAFETY: the wrapper owns the pipe handle exclusively and transfers that
// ownership into exactly one scoped listener worker at a time.
unsafe impl Send for OwnedPipeHandle {}

impl Drop for OwnedPipeHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 as isize != -1 {
            unsafe {
                DisconnectNamedPipe(self.0);
                CloseHandle(self.0);
            }
        }
    }
}
