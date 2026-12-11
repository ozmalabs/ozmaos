#![cfg(target_os = "windows")]
//! Windows named-pipe peer identity and app-session authority boundary.
//!
//! This crate gathers OS identity from an already-connected pipe and delegates
//! app/catalog authorization to an injected authority. It never derives an app
//! identity from a PID, executable path, or user SID by itself. The default
//! authority denies every session. A one-shot accept primitive is provided;
//! no persistent listener loop, frame parser/dispatcher, app launcher,
//! signed-catalog verifier, or settings backend exists yet.

use ozmaos_session_contracts::AppSessionContext;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStringExt;
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_PIPE_CONNECTED, HANDLE, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::{
    CopySid, GetLengthSid, GetSecurityDescriptorDacl, GetTokenInformation, IsValidAcl,
    IsValidSecurityDescriptor, RevertToSelf, TokenUser, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
    TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SYNCHRONIZE,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    ImpersonateNamedPipeClient, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, GetProcessTimes, OpenProcess, OpenProcessToken, OpenThreadToken,
    QueryFullProcessImageNameW, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
};

const MAX_TOKEN_INFORMATION_BYTES: usize = 64 * 1024;
const MAX_SID_BYTES: usize = 68;
const MAX_IMAGE_PATH_UNITS: usize = 32_768;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityDenied;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostBoundaryError {
    InvalidPipeName,
    InvalidServiceSecurityDescriptor,
    PipeCreationFailed,
    PipeConnectFailed,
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
/// injected authority. The caller may read request frames only after receiving
/// this value. Dropping it disconnects and closes the pipe instance.
pub struct AuthorizedPipeConnection {
    pipe: OwnedPipeHandle,
    pub session: AuthorizedWindowsSession,
}

impl AuthorizedPipeConnection {
    pub fn handle(&self) -> HANDLE {
        self.pipe.0
    }
}

/// Create a local named-pipe instance using an explicit service-selected DACL,
/// accept one client, and authorize it before returning the handle.
///
/// The helper rejects remote clients, requires the first instance, and does
/// not read pipe data. It never falls back to a default or permissive ACL.
pub fn create_and_accept_authorized_pipe<A: VerifiedCatalogSessionAuthority>(
    pipe_name: &str,
    security: &mut ServicePipeSecurity<'_>,
    authority: &A,
) -> Result<AuthorizedPipeConnection, HostBoundaryError> {
    let wide_name = local_pipe_name(pipe_name)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: (security.descriptor as *mut SECURITY_DESCRIPTOR).cast(),
        bInheritHandle: 0,
    };
    let pipe = unsafe {
        CreateNamedPipeW(
            wide_name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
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

    let connected = unsafe { ConnectNamedPipe(pipe.0, null_mut()) } != 0;
    if !connected && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
        return Err(HostBoundaryError::PipeConnectFailed);
    }

    let session = authorize_connected_pipe(pipe.0, authority)?;
    Ok(AuthorizedPipeConnection { pipe, session })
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
