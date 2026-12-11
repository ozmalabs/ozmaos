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

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use ozmaos_session_contracts::AppSessionContext;
use serde::{de, Deserialize, Deserializer, Serialize};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStringExt;
use std::path::Path;
use std::ptr::null_mut;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_INVALID_PARAMETER, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED,
    HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::{
    CopySid, GetLengthSid, GetSecurityDescriptorDacl, GetTokenInformation, IsValidAcl,
    IsValidSecurityDescriptor, RevertToSelf, TokenUser, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
    TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
    SYNCHRONIZE,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    ImpersonateNamedPipeClient, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentThread, GetProcessTimes, OpenProcess, OpenProcessToken,
    OpenThreadToken, QueryFullProcessImageNameW, WaitForSingleObject,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

const MAX_TOKEN_INFORMATION_BYTES: usize = 64 * 1024;
const MAX_SID_BYTES: usize = 68;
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
}

impl AuthorizedWindowsSession {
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
        Ok(())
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
            })
        {
            return Err(AuthorityDenied);
        }
        Ok(Self {
            payload: envelope.payload,
            verifying_key,
        })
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
        let entry = self
            .payload
            .entries
            .iter()
            .find(|entry| {
                entry.process_id == peer.process_id
                    && entry.process_created_filetime == peer.process_created_filetime
                    && entry.token_user_sid_hex.eq_ignore_ascii_case(&sid)
                    && peer.executable_path == OsStr::new(&entry.executable_path)
            })
            .ok_or(AuthorityDenied)?;
        let session = AuthorizedWindowsSession {
            context: entry.context.clone(),
            granted_capabilities: entry.granted_capabilities.iter().cloned().collect(),
            allowed_operations: entry.allowed_operations.iter().copied().collect(),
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
    InvalidPipeHandle,
    PeerPidUnavailable,
    PeerProcessUnavailable,
    PeerProcessExited,
    PeerIdentityUnavailable,
    ImpersonationUnavailable,
    AuthorityRejected,
}

/// Validated caller-selected absolute security descriptor for one pipe
/// creation. The descriptor and its ACL storage must remain valid and
/// unchanged through the `CreateNamedPipeW` call.
pub struct ServicePipeSecurity<'a> {
    descriptor: &'a mut SECURITY_DESCRIPTOR,
}

impl<'a> ServicePipeSecurity<'a> {
    /// Validate an explicit, non-null DACL from service policy.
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
        Ok(Self { descriptor })
    }
}

/// A connected pipe whose client has already been authenticated by the
/// injected authority. The raw pipe handle stays private; call
/// `serve_one_request_until` to process one bounded exchange. Dropping this
/// value disconnects and closes the pipe instance.
pub struct AuthorizedPipeConnection {
    pipe: OwnedPipeHandle,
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
        let result = if self.session.allowed_operations.contains(&request.operation) {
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
    /// request before `deadline`. Dropping the consumed connection closes the
    /// pipe after success or failure. Each partial I/O is overlapped; timeout
    /// cancellation is drained before its stack-owned OVERLAPPED is released.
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
        let mut prefix = [0_u8; 4];
        read_exact_until(self.pipe.0, &mut prefix, deadline)?;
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
        write_all_until(self.pipe.0, &response, deadline)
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
                let context = bridge.context_for(session)?;
                let request =
                    bridge.request_for(&context, request_id, operation, payload, deadline)?;
                bridge.dispatch(&context, &request, deadline)
            },
        )
    }
}

/// Typed broker faults emitted by the platform-neutral Windows wire adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PipeBrokerFault {
    InvalidRequest,
    Denied,
    Unsupported,
    Conflict,
    NotFound,
    ResourceExhausted,
    Unavailable,
    BackendUnavailable,
    Uncertain,
}

const PRIVATE_SETTINGS_CAPABILITY: &str = "org.ozma.app.settings.private";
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateSettingsGetPayload {
    key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateSettingsPutPayload {
    key: String,
    value: Value,
    expected_revision: u64,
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
    if !matches!(operation, 5 | 6) {
        return Err(PipeBrokerFault::Unsupported);
    }
    session.validate().map_err(|_| PipeBrokerFault::Denied)?;
    if !session
        .granted_capabilities
        .contains(PRIVATE_SETTINGS_CAPABILITY)
        || !session.allowed_operations.contains(&operation)
    {
        return Err(PipeBrokerFault::Denied);
    }
    if request_id.len() != 64
        || !request_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(PipeBrokerFault::InvalidRequest);
    }
    let settings = session
        .context
        .settings
        .as_ref()
        .ok_or(PipeBrokerFault::Denied)?;
    let scope = PrivateSettingsScope {
        app_id: settings.app_id.clone(),
        namespace: settings.namespace.clone(),
        app_instance: session.context.app_instance.clone(),
        limits: settings.limits.clone(),
        instance_continuity_authorized: settings.instance_continuity_authorized,
    };

    if operation == 5 {
        let request: PrivateSettingsGetPayload =
            serde_json::from_value(payload.clone()).map_err(|_| PipeBrokerFault::InvalidRequest)?;
        validate_settings_key(&request.key)?;
        let setting = backend
            .get(&scope, &request.key)
            .map_err(map_private_settings_error)?;
        let value_bytes =
            serde_json::to_vec(&setting.value).map_err(|_| PipeBrokerFault::BackendUnavailable)?;
        if value_bytes.len() > scope.limits.max_value_bytes {
            return Err(PipeBrokerFault::ResourceExhausted);
        }
        return serde_json::to_value(setting).map_err(|_| PipeBrokerFault::BackendUnavailable);
    }

    let request: PrivateSettingsPutPayload =
        serde_json::from_value(payload.clone()).map_err(|_| PipeBrokerFault::InvalidRequest)?;
    validate_settings_key(&request.key)?;
    let value_bytes =
        serde_json::to_vec(&request.value).map_err(|_| PipeBrokerFault::InvalidRequest)?;
    let total_bytes = request
        .key
        .len()
        .checked_add(value_bytes.len())
        .ok_or(PipeBrokerFault::ResourceExhausted)?;
    if value_bytes.len() > scope.limits.max_value_bytes || total_bytes > scope.limits.total_limit()
    {
        return Err(PipeBrokerFault::ResourceExhausted);
    }

    if let Some(receipt) = backend
        .lookup_receipt(&scope, request_id)
        .map_err(map_private_settings_error)?
    {
        if receipt.app_instance != scope.app_instance || !scope.instance_continuity_authorized {
            return Err(PipeBrokerFault::Uncertain);
        }
        if !receipt_matches_request(
            &receipt,
            request_id,
            &request.key,
            &request.value,
            request.expected_revision,
        ) {
            return Err(PipeBrokerFault::Conflict);
        }
        return Ok(settings_receipt_response(&receipt));
    }

    let receipt = backend
        .put(
            &scope,
            request_id,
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
        request_id,
        &request.key,
        &request.value,
        request.expected_revision,
    ) {
        return Err(PipeBrokerFault::Conflict);
    }
    Ok(settings_receipt_response(&receipt))
}

fn settings_receipt_response(receipt: &PrivateSettingsReceipt) -> Value {
    serde_json::json!({
        "request_id": receipt.request_id,
        "revision": receipt.revision,
    })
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
        PrivateSettingsBackendError::BackendUnavailable => PipeBrokerFault::BackendUnavailable,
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
    fn lost_reply_is_recovered_by_exact_receipt_lookup() {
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
        assert_eq!(backend.put_calls, 1, "exact replay did not mutate again");
        assert_eq!(backend.lookup_calls, 2);

        let changed = dispatch_private_settings(
            &authorized,
            request_id(),
            6,
            &json!({"key":"theme","value":"light","expected_revision":0}),
            &mut backend,
        );
        assert_eq!(changed, Err(PipeBrokerFault::Conflict));
        assert_eq!(backend.put_calls, 1);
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
            backend.put_calls, 1,
            "cross-instance retry caused another write"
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
    OzmaLogAppend,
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
            cancel_and_drain(pipe, overlapped);
            return Err(error);
        }
    };
    let waited = unsafe { WaitForSingleObject(event, wait_ms) };
    if waited == WAIT_TIMEOUT {
        cancel_and_drain(pipe, overlapped);
        return Err(PipeExchangeError::DeadlineExpired);
    }
    if waited != WAIT_OBJECT_0 {
        let error = unsafe { GetLastError() };
        cancel_and_drain(pipe, overlapped);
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

fn cancel_and_drain(pipe: HANDLE, overlapped: &OVERLAPPED) {
    unsafe {
        CancelIoEx(pipe, overlapped);
        // bWait=TRUE keeps the OVERLAPPED and caller buffer alive until the
        // canceled operation has completed, including the completion race.
        let mut transferred = 0_u32;
        GetOverlappedResult(pipe, overlapped, &mut transferred, 1);
    }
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
/// No request data is read before peer identity and app-session authority pass.
/// A synchronous authority that outlives the deadline is checked after it
/// returns and its connection is discarded; the authority is not preempted.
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
    let wide_name = local_pipe_name(pipe_name)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: (security.descriptor as *mut SECURITY_DESCRIPTOR).cast(),
        bInheritHandle: 0,
    };
    let pipe = unsafe {
        CreateNamedPipeW(
            wide_name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            MAX_PIPE_FRAME_BYTES,
            MAX_PIPE_FRAME_BYTES,
            0,
            &attributes,
        )
    };
    if pipe.is_null() || pipe as isize == -1 {
        return Err(HostBoundaryError::PipeCreationFailed);
    }
    let pipe = OwnedPipeHandle(pipe);

    connect_pipe_until(pipe.0, deadline)?;

    let session = authorize_connected_pipe(pipe.0, authority)?;
    if Instant::now() >= deadline {
        return Err(HostBoundaryError::PipeTimeout);
    }
    Ok(AuthorizedPipeConnection { pipe, session })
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
    mut shutdown: S,
    mut dispatch: F,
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
    let mut accepted = 0;
    while !shutdown() && Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let accept_timeout = remaining.min(LISTENER_ACCEPT_POLL);
        match create_and_accept_authorized_pipe_with_timeout(
            pipe_name,
            security,
            authority,
            accept_timeout,
        ) {
            Ok(connection) => {
                accepted += 1;
                let _ = connection
                    .serve_one_request_until(deadline, &mut dispatch)
                    .map_err(ListenerError::PipeIo);
            }
            Err(HostBoundaryError::PipeTimeout) => continue,
            Err(HostBoundaryError::AuthorityRejected)
            | Err(HostBoundaryError::PeerPidUnavailable)
            | Err(HostBoundaryError::PeerProcessUnavailable)
            | Err(HostBoundaryError::PeerProcessExited)
            | Err(HostBoundaryError::PeerIdentityUnavailable)
            | Err(HostBoundaryError::ImpersonationUnavailable)
            | Err(HostBoundaryError::PipeConnectFailed) => continue,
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
    match wait_overlapped_until(pipe, &overlapped, event.0, deadline) {
        Ok(_) => Ok(()),
        Err(PipeExchangeError::DeadlineExpired) => Err(HostBoundaryError::PipeTimeout),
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
    let session = authority
        .authorize(&peer)
        .map_err(|_| HostBoundaryError::AuthorityRejected)?;
    session.validate()?;
    Ok(session)
}

fn peer_identity(pipe: HANDLE) -> Result<WindowsPeerIdentity, HostBoundaryError> {
    let mut process_id = 0_u32;
    if unsafe { GetNamedPipeClientProcessId(pipe, &mut process_id) } == 0 || process_id == 0 {
        return Err(HostBoundaryError::PeerPidUnavailable);
    }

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
    let token_user_sid = impersonated_pipe_user_sid(pipe)?;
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

fn impersonated_pipe_user_sid(pipe: HANDLE) -> Result<Vec<u8>, HostBoundaryError> {
    if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
        return Err(HostBoundaryError::ImpersonationUnavailable);
    }

    // Keep all fallible token work in this closure so every ordinary return
    // path reaches RevertToSelf before the authority can be called.
    let token_result = (|| {
        let mut token = null_mut();
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0 {
            return Err(HostBoundaryError::PeerIdentityUnavailable);
        }
        let token = OwnedHandle(token);
        token_sid(token.0)
    })();

    if unsafe { RevertToSelf() } == 0 {
        // Windows recommends terminating the process if impersonation cannot
        // be reverted. Returning would let caller code continue as the peer.
        std::process::abort();
    }
    token_result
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
