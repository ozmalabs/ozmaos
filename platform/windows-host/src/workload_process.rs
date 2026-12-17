//! Windows native-process provider for the 2C workload lifecycle.
//!
//! This is a development host adapter. Its immutable launch registry is
//! supplied by host policy and is deliberately separate from signed pipe
//! client catalogs. Requests select only a digest already present there.

use super::window_station::{
    lock_process_window_station, PrivateWindowObjects, ProcessWindowStationGuard,
};
use super::WindowsWorkloadLifecycleProviderFactory;
use super::{
    check_settings_sidecar, map_private_settings_error, map_sqlite_error, pin_sqlite_database_path,
    validate_settings_database_path, SqliteDatabasePathLease,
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
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::Condvar;
use std::sync::OnceLock;
use std::sync::{Arc, Mutex};
#[cfg(debug_assertions)]
use windows_service::service::ServiceAccess;
#[cfg(debug_assertions)]
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
#[cfg(debug_assertions)]
use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, GetLastError, LocalFree, SetLastError, ERROR_ALREADY_EXISTS,
    ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_TOKEN, ERROR_PATH_NOT_FOUND, HANDLE,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Globalization::{CompareStringOrdinal, CSTR_EQUAL};
use windows_sys::Win32::Security::Authorization::SE_WINDOW_OBJECT;
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    AccessCheck, AclSizeInformation, AddAccessAllowedAceEx, AddAce, AdjustTokenPrivileges, CopySid,
    CreateRestrictedToken, DuplicateToken, DuplicateTokenEx, GetAce, GetAclInformation,
    GetLengthSid, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
    GetSecurityDescriptorOwner, GetTokenInformation, InitializeAcl, IsTokenRestricted, IsValidAcl,
    IsValidSecurityDescriptor, IsValidSid, LookupAccountNameW, LookupPrivilegeValueW,
    MakeAbsoluteSD, MapGenericMask, SecurityImpersonation, SetSecurityDescriptorDacl,
    SetUserObjectSecurity, SidTypeUser, SidTypeWellKnownGroup, TokenElevation, TokenGroups,
    TokenPrimary, TokenPrivileges, TokenRestrictedSids, TokenSessionId, TokenType, TokenUser,
    ACCESS_ALLOWED_ACE, ACCESS_DENIED_ACE, ACE_HEADER, ACL, ACL_REVISION, ACL_SIZE_INFORMATION,
    DACL_SECURITY_INFORMATION, DISABLE_MAX_PRIVILEGE, GENERIC_MAPPING, GROUP_SECURITY_INFORMATION,
    INHERIT_ONLY_ACE, LUID_AND_ATTRIBUTES, OWNER_SECURITY_INFORMATION, PRIVILEGE_SET,
    PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE,
    SE_DACL_PROTECTED, SID_AND_ATTRIBUTES, SID_NAME_USE, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_ELEVATION, TOKEN_GROUPS, TOKEN_PRIVILEGES,
    TOKEN_QUERY, TOKEN_USER,
};
#[cfg(any(debug_assertions, test))]
use windows_sys::Win32::Security::{
    GetSecurityDescriptorGroup, SetSecurityDescriptorGroup, SetSecurityDescriptorOwner, TokenOwner,
    TokenPrimaryGroup, TOKEN_OWNER, TOKEN_PRIMARY_GROUP,
};
use windows_sys::Win32::Security::{ImpersonateLoggedOnUser, RevertToSelf};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileInformationByHandle, GetFinalPathNameByHandleW, BY_HANDLE_FILE_INFORMATION,
    DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD, FILE_EXECUTE, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ, FILE_TRAVERSE, FILE_WRITE_ATTRIBUTES,
    FILE_WRITE_DATA, FILE_WRITE_EA, OPEN_EXISTING, READ_CONTROL, VOLUME_NAME_DOS, WRITE_DAC,
    WRITE_OWNER,
};
#[cfg(test)]
use windows_sys::Win32::Storage::FileSystem::{
    CreateSymbolicLinkW, SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE, SYMBOLIC_LINK_FLAG_DIRECTORY,
};
#[cfg(debug_assertions)]
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_WRITE};
#[cfg(debug_assertions)]
use windows_sys::Win32::System::Console::{AllocConsole, FreeConsole, GetConsoleWindow};
#[cfg(debug_assertions)]
use windows_sys::Win32::System::Environment::{FreeEnvironmentStringsW, GetEnvironmentStringsW};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
    JobObjectCpuRateControlInformation, JobObjectExtendedLimitInformation, OpenJobObjectW,
    QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION,
    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_CPU_RATE_CONTROL_ENABLE, JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_CPU_RATE_CONTROL,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
#[cfg(test)]
use windows_sys::Win32::System::Memory::{
    VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CloseWindowStation, GetProcessWindowStation, GetThreadDesktop,
    GetUserObjectInformationW, OpenDesktopW, OpenWindowStationW, UOI_NAME,
};
use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;
use windows_sys::Win32::System::Threading::CreateProcessAsUserW;
#[cfg(debug_assertions)]
use windows_sys::Win32::System::Threading::CreateProcessWithTokenW;
use windows_sys::Win32::System::Threading::GetExitCodeProcess;
use windows_sys::Win32::System::Threading::CREATE_UNICODE_ENVIRONMENT;
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess,
    GetCurrentThread, GetCurrentThreadId, InitializeProcThreadAttributeList, OpenEventW,
    OpenProcessToken, OpenThreadToken, ResumeThread, SetEvent, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject, CREATE_SUSPENDED, EVENT_MODIFY_STATE,
    EXTENDED_STARTUPINFO_PRESENT, PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    STARTUPINFOEXW, STARTUPINFOW,
};
#[cfg(debug_assertions)]
use windows_sys::Win32::UI::WindowsAndMessaging::{IsWindowVisible, ShowWindow, SW_HIDE};

#[link(name = "advapi32")]
unsafe extern "system" {
    fn GetSecurityInfo(
        handle: HANDLE,
        object_type: u32,
        security_info: u32,
        owner: *mut *mut core::ffi::c_void,
        group: *mut *mut core::ffi::c_void,
        dacl: *mut *mut ACL,
        sacl: *mut *mut ACL,
        descriptor: *mut *mut core::ffi::c_void,
    ) -> u32;
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn RtlGetLastNtStatus() -> i32;
}

#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenRandom(
        algorithm: *mut core::ffi::c_void,
        buffer: *mut u8,
        buffer_len: u32,
        flags: u32,
    ) -> i32;
}

const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

#[cfg(debug_assertions)]
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtOpenDirectoryObject(
        directory_handle: *mut HANDLE,
        desired_access: u32,
        object_attributes: *const NativeObjectAttributes,
    ) -> i32;
    fn NtOpenSection(
        section_handle: *mut HANDLE,
        desired_access: u32,
        object_attributes: *const NativeObjectAttributes,
    ) -> i32;
}

#[cfg(debug_assertions)]
#[repr(C)]
struct NativeUnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[cfg(debug_assertions)]
#[repr(C)]
struct NativeObjectAttributes {
    length: u32,
    root_directory: HANDLE,
    object_name: *const NativeUnicodeString,
    attributes: u32,
    security_descriptor: *const core::ffi::c_void,
    security_quality_of_service: *const core::ffi::c_void,
}

const WORKLOAD_SQLITE_SCHEMA_VERSION_V1: i64 = 1;
const WORKLOAD_SQLITE_SCHEMA_VERSION_V2: i64 = 2;
const WORKLOAD_SQLITE_SCHEMA_VERSION_V3: i64 = 3;
const WORKLOAD_SQLITE_SCHEMA_VERSION_V4: i64 = 4;
const WORKLOAD_SQLITE_SCHEMA_VERSION: i64 = 5;
const WORKLOAD_SQLITE_MAX_BYTES: u64 = 128 * 1024 * 1024;
const WORKLOAD_SQLITE_MAX_ROW_BYTES: i32 = 1_100_000;
const WORKLOAD_SQLITE_MAX_RECORDS: i64 = 4096;
const WORKLOAD_SQLITE_MAX_RECEIPTS: i64 = 4096;
const DEFAULT_MAX_ACTIVE_WORKLOADS: usize = 64;
// Keep one durable Stop receipt available for each possible workload record,
// even after the ordinary Submit/replay receipt budget is exhausted.
const WORKLOAD_SQLITE_MAX_STOP_RESERVE: i64 = WORKLOAD_SQLITE_MAX_RECORDS;
const WORKLOAD_SQLITE_MAX_TOTAL_RECEIPTS: i64 =
    WORKLOAD_SQLITE_MAX_RECEIPTS + WORKLOAD_SQLITE_MAX_STOP_RESERVE;
const WINDOW_STATION_ALL_ACCESS: u32 = 0x000f_037f;
const DESKTOP_ALL_ACCESS: u32 = 0x000f_01ff;
const WINSTA_READATTRIBUTES: u32 = 0x0000_0002;
const DESKTOP_READOBJECTS: u32 = 0x0000_0001;
const JOB_OBJECT_ALL_ACCESS_MASK: u32 = 0x001f_001f;
const JOB_OBJECT_SYNCHRONIZE_ACCESS: u32 = 0x0010_0000;
const JOB_OBJECT_QUERY_ACCESS: u32 = 0x0000_0004;
const JOB_OBJECT_TERMINATE_ACCESS: u32 = 0x0000_0008;
const JOB_OBJECT_SET_ATTRIBUTES_ACCESS: u32 = 0x0000_0002;
const JOB_OBJECT_RECOVERY_ACCESS: u32 = READ_CONTROL
    | JOB_OBJECT_QUERY_ACCESS
    | JOB_OBJECT_TERMINATE_ACCESS
    | JOB_OBJECT_SYNCHRONIZE_ACCESS;
const OWNER_RIGHTS_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 3, 4, 0, 0, 0];
const WORKLOAD_META_SCHEMA: &str =
    "CREATE TABLE workload_meta (singleton INTEGER NOT NULL PRIMARY KEY CHECK(singleton=1), store_revision INTEGER NOT NULL CHECK(store_revision>=0)) WITHOUT ROWID";
const WORKLOAD_RECORDS_SCHEMA_V3: &str =
    "CREATE TABLE workload_records (workload_id TEXT NOT NULL PRIMARY KEY, owner TEXT NOT NULL, app_instance TEXT NOT NULL, session_id TEXT NOT NULL, workload_revision INTEGER NOT NULL CHECK(workload_revision>0), backend TEXT NOT NULL CHECK(backend='native_process'), artifact_digest TEXT NOT NULL, desired_phase TEXT NOT NULL CHECK(desired_phase IN ('running','stopped')), observation TEXT NOT NULL CHECK(observation IN ('active','lost','failed','stopped')), failure TEXT CHECK(failure IS NULL OR failure IN ('start_failed','process_exited')), admission_reservation_id TEXT) WITHOUT ROWID";
const WORKLOAD_RECORDS_SCHEMA: &str =
    "CREATE TABLE workload_records (workload_id TEXT NOT NULL PRIMARY KEY, owner TEXT NOT NULL, app_instance TEXT NOT NULL, session_id TEXT NOT NULL, workload_revision INTEGER NOT NULL CHECK(workload_revision>0), backend TEXT NOT NULL CHECK(backend='native_process'), artifact_digest TEXT NOT NULL, desired_phase TEXT NOT NULL CHECK(desired_phase IN ('running','stopped')), observation TEXT NOT NULL CHECK(observation IN ('active','lost','failed','stopped')), failure TEXT CHECK(failure IS NULL OR failure IN ('start_failed','process_exited')), admission_reservation_id TEXT, job_name TEXT CHECK(job_name IS NULL OR (length(job_name)>0 AND length(job_name)<=255))) WITHOUT ROWID";
const WORKLOAD_RECEIPTS_SCHEMA: &str =
    "CREATE TABLE workload_receipts (owner TEXT NOT NULL, app_instance TEXT NOT NULL, session_id TEXT NOT NULL, request_id TEXT NOT NULL, operation TEXT NOT NULL CHECK(operation IN ('submit','stop')), request_hash BLOB NOT NULL CHECK(length(request_hash)=32), store_revision INTEGER NOT NULL CHECK(store_revision>0), workload_revision INTEGER NOT NULL CHECK(workload_revision>0), PRIMARY KEY(owner,app_instance,session_id,request_id)) WITHOUT ROWID";
const WORKLOAD_KEEPER_RELEASES_SCHEMA: &str =
    "CREATE TABLE workload_keeper_releases (job_name TEXT NOT NULL PRIMARY KEY CHECK(length(job_name)>0 AND length(job_name)<=255), state TEXT NOT NULL CHECK(state IN ('preparing','release_pending'))) WITHOUT ROWID";
const WINDOW_OBJECT_ACE_OWNERSHIP_V2_SCHEMA: &str = "CREATE TABLE window_object_ace_ownership (object_kind TEXT NOT NULL CHECK(object_kind IN ('window_station','desktop')), object_name TEXT NOT NULL CHECK(length(object_name)>0 AND length(object_name)<=32767), ace_type INTEGER NOT NULL CHECK(ace_type=0), ace_flags INTEGER NOT NULL CHECK(ace_flags BETWEEN 0 AND 255), access_mask INTEGER NOT NULL CHECK(access_mask>0 AND access_mask<=4294967295), trustee_sid BLOB NOT NULL CHECK(length(trustee_sid) BETWEEN 8 AND 68), owner_sid BLOB NOT NULL CHECK(length(owner_sid) BETWEEN 8 AND 68), group_sid BLOB NOT NULL CHECK(length(group_sid) BETWEEN 8 AND 68), baseline_dacl_sha256 BLOB NOT NULL CHECK(length(baseline_dacl_sha256)=32), ownership_state TEXT NOT NULL CHECK(ownership_state IN ('pending','installed','cleanup_pending')), PRIMARY KEY(object_kind,object_name,ace_type,ace_flags,access_mask,trustee_sid)) WITHOUT ROWID";
const WINDOW_OBJECT_ACE_OWNERSHIP_SCHEMA: &str = "CREATE TABLE window_object_ace_ownership (object_kind TEXT NOT NULL CHECK(object_kind IN ('window_station','desktop')), object_name TEXT NOT NULL CHECK(length(object_name)>0 AND length(object_name)<=32767), parent_station_name TEXT NOT NULL CHECK(length(parent_station_name)<=32767), identity_state TEXT NOT NULL CHECK(identity_state IN ('resolved','legacy_unresolved')), ace_type INTEGER NOT NULL CHECK(ace_type=0), ace_flags INTEGER NOT NULL CHECK(ace_flags BETWEEN 0 AND 255), access_mask INTEGER NOT NULL CHECK(access_mask>0 AND access_mask<=4294967295), trustee_sid BLOB NOT NULL CHECK(length(trustee_sid) BETWEEN 8 AND 68), owner_sid BLOB NOT NULL CHECK(length(owner_sid) BETWEEN 8 AND 68), group_sid BLOB NOT NULL CHECK(length(group_sid) BETWEEN 8 AND 68), baseline_dacl_sha256 BLOB NOT NULL CHECK(length(baseline_dacl_sha256)=32), ownership_state TEXT NOT NULL CHECK(ownership_state IN ('pending','installed','cleanup_pending')), CHECK((object_kind='window_station' AND identity_state='resolved' AND parent_station_name=object_name) OR (object_kind='desktop' AND ((identity_state='resolved' AND length(parent_station_name)>0) OR (identity_state='legacy_unresolved' AND parent_station_name='')))), PRIMARY KEY(object_kind,parent_station_name,object_name,ace_type,ace_flags,access_mask,trustee_sid)) WITHOUT ROWID";

/// Fixed host-selected invocation for an exact artifact digest. No request
/// field can alter its image, arguments, or working directory.
#[derive(Debug, Clone)]
pub struct NativeProcessLaunch {
    pub image: PathBuf,
    pub arguments: Vec<OsString>,
    pub working_directory: Option<PathBuf>,
    /// Host-selected limits applied to the contained Job Object before the
    /// suspended process is assigned or resumed.
    pub resource_limits: WindowsJobResourceLimits,
}

/// Resource ceilings selected by host policy for an artifact launch.
///
/// `cpu_rate_basis_points` is a hard cap in 1/10000 units of total system CPU
/// capacity. `job_memory_limit_bytes` is aggregate job commit charge, not RSS
/// or a physical-resident-memory ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowsJobResourceLimits {
    pub cpu_rate_basis_points: u32,
    pub job_memory_limit_bytes: u64,
    pub active_process_limit: u32,
}

impl WindowsJobResourceLimits {
    const MIN_MEMORY_BYTES: u64 = 64 * 1024 * 1024;
    const MAX_MEMORY_BYTES: u64 = 64 * 1024 * 1024 * 1024;
    const MAX_ACTIVE_PROCESSES: u32 = 1024;

    fn validate(self) -> Result<(), BrokerFault> {
        if !(1..=10_000).contains(&self.cpu_rate_basis_points)
            || !(Self::MIN_MEMORY_BYTES..=Self::MAX_MEMORY_BYTES)
                .contains(&self.job_memory_limit_bytes)
            || !(1..=Self::MAX_ACTIVE_PROCESSES).contains(&self.active_process_limit)
            || usize::try_from(self.job_memory_limit_bytes).is_err()
        {
            return Err(BrokerFault::Unavailable);
        }
        Ok(())
    }
}

impl Default for WindowsJobResourceLimits {
    fn default() -> Self {
        Self {
            cpu_rate_basis_points: 5_000,
            job_memory_limit_bytes: 512 * 1024 * 1024,
            active_process_limit: 16,
        }
    }
}

/// Host-owned exact digest -> invocation mapping. Keep this registry separate
/// from catalogs used to authenticate pipe clients.
#[derive(Debug, Clone)]
pub struct NativeProcessLaunchRegistry {
    entries: BTreeMap<String, NativeProcessLaunch>,
    ambiguous_digests: BTreeSet<String>,
    trusted_root: Option<Arc<TrustedLaunchRoot>>,
    /// Host-owned ceiling on distinct workloads whose desired phase is
    /// Running, including unresolved/lost records and in-flight starts.
    max_active_workloads: usize,
    #[cfg(debug_assertions)]
    candidate_boundary_probe: Option<CandidateBoundaryProbeContext>,
}

impl Default for NativeProcessLaunchRegistry {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            ambiguous_digests: BTreeSet::new(),
            trusted_root: None,
            max_active_workloads: DEFAULT_MAX_ACTIVE_WORKLOADS,
            #[cfg(debug_assertions)]
            candidate_boundary_probe: None,
        }
    }
}

#[cfg(debug_assertions)]
#[derive(Clone, Debug)]
struct CandidateBoundaryProbeContext {
    pipe_dacl_sddl: String,
    service_name: String,
    private_window_objects: bool,
    ace_journal_crash_point: Option<AceJournalCrashPoint>,
}

#[cfg(debug_assertions)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AceJournalCrashPoint {
    PendingPersisted,
    DaclWritten,
}

/// A host-configured, immutable namespace from which workload images may be
/// launched. Directory handles for the root and its ancestors remain open so
/// process creation cannot follow a replaced ancestor while a launch is checked.
/// An optional restricted primary token separates workload access from the
/// service account's own filesystem rights.
pub struct TrustedLaunchRoot {
    path: PathBuf,
    _components: Vec<OwnedHandle>,
    workload_token: Option<RestrictedWorkloadLaunchToken>,
    keeper_token: OnceLock<Result<RestrictedJobKeeperToken, BrokerFault>>,
    #[cfg(test)]
    test_only_untrusted: bool,
}

/// Private authority used only for OzmaOS workload restriction SIDs. Keep this
/// distinct from the service account SID, which grants access to service state.
pub(super) const OZMA_WORKLOAD_SID_AUTHORITY: [u8; 6] = [0x4f, 0x5a, 0x4d, 0x41, 0, 1];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C, align(4))]
struct WorkloadRestrictingSid([u8; SECURITY_MAX_SID_SIZE as usize]);

#[cfg(debug_assertions)]
#[derive(Clone, Copy)]
#[repr(C, align(4))]
struct RestrictionProbeSid([u8; 16]);

#[cfg(debug_assertions)]
struct CandidateRestrictionProbeToken {
    primary: OwnedHandle,
    impersonation: OwnedHandle,
}

#[cfg(debug_assertions)]
struct CandidateLaunchProbeContext<'a> {
    job: HANDLE,
    image: &'a [u16],
    command_line: &'a [u16],
    directory: &'a [u16],
    startup: &'a STARTUPINFOW,
    environment: &'a [u16],
    station: HANDLE,
    desktop: HANDLE,
}

#[cfg(any(debug_assertions, test))]
fn candidate_launch_probe_command_line(image: &PathBuf) -> Vec<u16> {
    // The SCM fixture's default mode spawns a descendant. Keep the diagnostic
    // probe to one process so it cannot leave that descendant in the workload
    // Job Object after the probe root is terminated.
    make_command_line(image, &[OsString::from("--child")])
}

/// Debug-only console ownership for the native SCM launch experiment.
#[cfg(debug_assertions)]
struct ScopedServiceConsole {
    allocated: bool,
}

#[cfg(debug_assertions)]
impl ScopedServiceConsole {
    fn attach_if_missing(observe: &mut impl FnMut(&str)) -> Option<Self> {
        Self::attach_if_missing_for(observe, "process:create")
    }

    fn attach_if_missing_for(observe: &mut impl FnMut(&str), stage: &str) -> Option<Self> {
        let existing_window = unsafe { GetConsoleWindow() };
        if !existing_window.is_null() {
            observe(&format!(
                "{stage}:console=(before=attached,allocated=false,window={existing_window:p},hidden={})",
                unsafe { IsWindowVisible(existing_window) } == 0
            ));
            return Some(Self { allocated: false });
        }

        if unsafe { AllocConsole() } == 0 {
            let error = unsafe { GetLastError() };
            observe(&format!(
                "{stage}:console=(before=detached,allocated=false,error={error})"
            ));
            return None;
        }
        let window = unsafe { GetConsoleWindow() };
        if !window.is_null() {
            unsafe { ShowWindow(window, SW_HIDE) };
        }
        let hidden = !window.is_null() && unsafe { IsWindowVisible(window) } == 0;
        observe(&format!(
            "{stage}:console=(before=detached,allocated=true,window-present={},hidden={hidden})",
            !window.is_null()
        ));
        Some(Self { allocated: true })
    }
}

#[cfg(debug_assertions)]
impl Drop for ScopedServiceConsole {
    fn drop(&mut self) {
        if self.allocated {
            unsafe { FreeConsole() };
        }
    }
}

#[cfg(debug_assertions)]
impl RestrictionProbeSid {
    fn as_bytes(&self) -> &[u8] {
        &self.0[..8 + usize::from(self.0[1]) * size_of::<u32>()]
    }
}

#[cfg(debug_assertions)]
const RESTRICTION_PROBE_SIDS: [(&str, RestrictionProbeSid); 5] = [
    (
        "builtin-users",
        RestrictionProbeSid([1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 33, 2, 0, 0]),
    ),
    (
        "authenticated-users",
        RestrictionProbeSid([1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0, 0, 0, 0, 0]),
    ),
    (
        "all-application-packages",
        RestrictionProbeSid([1, 2, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 1, 0, 0, 0]),
    ),
    (
        "all-restricted-application-packages",
        RestrictionProbeSid([1, 2, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 2, 0, 0, 0]),
    ),
    (
        "nt-authority-restricted",
        RestrictionProbeSid([1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0, 0, 0, 0, 0]),
    ),
];

impl WorkloadRestrictingSid {
    fn for_service_name(service_name: &str) -> Result<Self, BrokerFault> {
        if service_name.is_empty()
            || service_name.len() > 256
            || !service_name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        {
            return Err(BrokerFault::Denied);
        }
        let normalized = service_name.to_ascii_lowercase();
        let mut hash = Sha256::new();
        hash.update(b"org.ozma.workload-restricting-sid.v1\0");
        hash.update(normalized.as_bytes());
        let digest = hash.finalize();
        let sub_authorities = [
            1,
            u32::from_be_bytes(digest[0..4].try_into().map_err(|_| BrokerFault::Denied)?),
            u32::from_be_bytes(digest[4..8].try_into().map_err(|_| BrokerFault::Denied)?),
            u32::from_be_bytes(digest[8..12].try_into().map_err(|_| BrokerFault::Denied)?),
        ];
        let mut sid = Self([0; SECURITY_MAX_SID_SIZE as usize]);
        sid.0[0] = 1;
        sid.0[1] = sub_authorities.len() as u8;
        sid.0[2..8].copy_from_slice(&OZMA_WORKLOAD_SID_AUTHORITY);
        for (index, sub_authority) in sub_authorities.iter().enumerate() {
            let offset = 8 + index * size_of::<u32>();
            sid.0[offset..offset + size_of::<u32>()].copy_from_slice(&sub_authority.to_le_bytes());
        }
        if unsafe { IsValidSid(sid.as_ptr()) } == 0 {
            return Err(BrokerFault::Denied);
        }
        Ok(sid)
    }

    fn as_bytes(&self) -> &[u8] {
        &self.0[..8 + usize::from(self.0[1]) * size_of::<u32>()]
    }

    fn as_ptr(&self) -> *mut core::ffi::c_void {
        self.0.as_ptr().cast_mut().cast()
    }
}

/// Primary workload token plus the independent per-service restricting SID.
pub struct RestrictedWorkloadLaunchToken {
    token: OwnedHandle,
    restricting_sid: WorkloadRestrictingSid,
    keeper_sid: WorkloadKeeperSid,
}

impl std::fmt::Debug for RestrictedWorkloadLaunchToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestrictedWorkloadLaunchToken")
            .field("restricting_sid", &self.restricting_sid)
            .finish_non_exhaustive()
    }
}

impl RestrictedWorkloadLaunchToken {
    /// Return the stable textual restricting SID used by the service fixture
    /// and ACL provisioning for this service name.
    pub fn restricting_sid_string_for_service(service_name: &str) -> Result<String, BrokerFault> {
        Ok(WorkloadRestrictingSid::for_service_name(service_name)?.to_string())
    }

    fn handle(&self) -> HANDLE {
        self.token.0
    }

    /// Build a primary restricted token from the current service identity.
    /// All privileges except the harmless launch-policy allowlist are removed;
    /// the service token itself remains unchanged for SCM and pipe authority.
    pub fn from_current_process(service_name: &str) -> Result<Self, BrokerFault> {
        let restricting_sid = WorkloadRestrictingSid::for_service_name(service_name)?;
        let keeper_sid = WorkloadKeeperSid::for_service_name(service_name)?;
        let mut source_token = null_mut();
        if unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_DUPLICATE,
                &mut source_token,
            )
        } == 0
            || source_token.is_null()
        {
            return Err(win32_failure("OpenProcessToken(restricted workload token)"));
        }
        let source_token = OwnedHandle(source_token);
        if token_contains_sid(source_token.0, &restricting_sid)? {
            return Err(BrokerFault::Denied);
        }
        let privileges = token_information(source_token.0, TokenPrivileges)?;
        if privileges.byte_len < std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges) {
            return Err(BrokerFault::Denied);
        }
        let raw = unsafe { &*privileges.words.as_ptr().cast::<TOKEN_PRIVILEGES>() };
        let count = raw.PrivilegeCount as usize;
        let byte_len = count
            .checked_mul(size_of::<LUID_AND_ATTRIBUTES>())
            .and_then(|length| {
                std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges).checked_add(length)
            })
            .ok_or(BrokerFault::Denied)?;
        if byte_len > privileges.byte_len {
            return Err(BrokerFault::Denied);
        }
        let source_privileges =
            unsafe { std::slice::from_raw_parts(raw.Privileges.as_ptr(), count) };
        if !source_privileges.iter().any(|privilege| {
            (privilege.Luid.LowPart, privilege.Luid.HighPart) == (23, 0)
                && privilege.Attributes & windows_sys::Win32::Security::SE_PRIVILEGE_REMOVED == 0
        }) {
            return Err(BrokerFault::Denied);
        }
        let delete_privileges = source_privileges
            .iter()
            .copied()
            .filter(|privilege| {
                // SeChangeNotify is retained so the workload can traverse
                // ancestors without per-service ACEs on shared directories.
                ![(23, 0)].contains(&(privilege.Luid.LowPart, privilege.Luid.HighPart))
            })
            .collect::<Vec<_>>();

        let restricting_sid_attribute = SID_AND_ATTRIBUTES {
            Sid: restricting_sid.as_ptr(),
            Attributes: 0, // Restricted SIDs are always enabled; API requires zero.
        };
        let mut restricted_token = null_mut();
        if unsafe {
            CreateRestrictedToken(
                source_token.0,
                0,
                0,
                null(),
                delete_privileges.len() as u32,
                if delete_privileges.is_empty() {
                    null()
                } else {
                    delete_privileges.as_ptr()
                },
                1,
                &restricting_sid_attribute,
                &mut restricted_token,
            )
        } == 0
            || restricted_token.is_null()
        {
            return Err(win32_failure("CreateRestrictedToken(workload)"));
        }
        let restricted_token = OwnedHandle(restricted_token);
        if unsafe { IsTokenRestricted(restricted_token.0) } == 0 {
            return Err(BrokerFault::Denied);
        }
        // CreateRestrictedToken preserves the source handle's access mask.
        // CreateProcessWithTokenW requires TOKEN_ASSIGN_PRIMARY as well as
        // query and duplicate access, so request exactly that launch access on
        // a duplicate of the already restricted primary token.
        let mut launch_token = null_mut();
        if unsafe {
            DuplicateTokenEx(
                restricted_token.0,
                TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_PRIVILEGES,
                null(),
                SecurityImpersonation,
                TokenPrimary,
                &mut launch_token,
            )
        } == 0
            || launch_token.is_null()
        {
            return Err(win32_failure(
                "DuplicateTokenEx(restricted workload primary)",
            ));
        }
        let launch_token = OwnedHandle(launch_token);
        if unsafe { IsTokenRestricted(launch_token.0) } == 0 {
            return Err(BrokerFault::Denied);
        }
        let mut traverse_privilege = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: windows_sys::Win32::Foundation::LUID {
                    LowPart: 23,
                    HighPart: 0,
                },
                Attributes: windows_sys::Win32::Security::SE_PRIVILEGE_ENABLED,
            }],
        };
        unsafe { SetLastError(0) };
        if unsafe {
            AdjustTokenPrivileges(
                launch_token.0,
                0,
                &mut traverse_privilege,
                0,
                null_mut(),
                null_mut(),
            )
        } == 0
            || unsafe { GetLastError() } != 0
        {
            return Err(win32_failure("AdjustTokenPrivileges(SeChangeNotify)"));
        }
        let _access_check_token =
            validate_launch_token(launch_token.0, Some(&restricting_sid), &mut |_| {})?;
        Ok(Self {
            token: launch_token,
            restricting_sid,
            keeper_sid,
        })
    }
}

impl std::fmt::Debug for TrustedLaunchRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustedLaunchRoot")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl TrustedLaunchRoot {
    fn job_keeper_token(&self) -> Result<&RestrictedJobKeeperToken, BrokerFault> {
        let sid = self
            .workload_token
            .as_ref()
            .ok_or(BrokerFault::Denied)?
            .keeper_sid;
        self.keeper_token
            .get_or_init(|| RestrictedJobKeeperToken::from_current_process(sid))
            .as_ref()
            .map_err(|_| BrokerFault::Denied)
    }

    /// Validate the configured root and retain protected directory handles.
    /// The root must be owned by SYSTEM or TrustedInstaller;
    /// the inherited service token must be unprivileged and unable to mutate
    /// any ancestor or the root itself.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, BrokerFault> {
        Self::open_with_observer(path, |_| {})
    }

    /// Open a trusted root while reporting bounded startup stages to a
    /// caller-owned diagnostic sink. The observer receives only stage labels
    /// and security token metadata; it cannot affect authorization decisions.
    pub fn open_with_observer(
        path: impl AsRef<Path>,
        observe: impl FnMut(&str),
    ) -> Result<Self, BrokerFault> {
        Self::open_with_launch_token_and_observer(path, None, observe)
    }

    /// Open a trusted root for workloads launched with a separately restricted
    /// token. The token is validated and retained for process creation and all
    /// root/file access checks.
    pub fn open_with_launch_token(
        path: impl AsRef<Path>,
        token: RestrictedWorkloadLaunchToken,
    ) -> Result<Self, BrokerFault> {
        Self::open_with_launch_token_and_observer(path, Some(token), |_| {})
    }

    /// Observer-enabled variant used by the service startup report.
    pub fn open_with_launch_token_and_observer(
        path: impl AsRef<Path>,
        workload_token: Option<RestrictedWorkloadLaunchToken>,
        mut observe: impl FnMut(&str),
    ) -> Result<Self, BrokerFault> {
        let path = path.as_ref();
        observe("path-check:start");
        if !path.is_absolute()
            || path.components().any(|part| {
                matches!(
                    part,
                    std::path::Component::CurDir | std::path::Component::ParentDir
                )
            })
        {
            return Err(BrokerFault::Denied);
        }
        observe("token-check:start");
        let access_token = match workload_token.as_ref() {
            Some(token) => {
                validate_launch_token(token.handle(), Some(&token.restricting_sid), &mut observe)
            }
            None => reject_privileged_inherited_token_with_observer(&mut observe),
        }
        .map_err(|error| {
            observe(&format!("token-check:error:{error:?}"));
            error
        })?;
        observe("token-check:ready");

        let mut candidates = path
            .ancestors()
            .filter(|candidate| !candidate.as_os_str().is_empty())
            .collect::<Vec<_>>();
        candidates.reverse();
        let mut handles = Vec::with_capacity(candidates.len());
        let mut final_root = None;
        for (index, candidate) in candidates.iter().enumerate() {
            let context = candidate.to_string_lossy().into_owned();
            observe(&format!("component-{index}:open:start"));
            #[cfg(test)]
            eprintln!("launch root component: opening {context}");
            let handle = open_directory_component(candidate).map_err(|error| {
                observe(&format!("component-{index}:open:error:{error:?}"));
                error
            })?;
            observe(&format!("component-{index}:open:ready"));
            validate_directory_handle(
                handle.0,
                index + 1 == candidates.len(),
                index + 1 == candidates.len(),
                index + 1 == candidates.len(),
                &context,
                access_token.0,
            )
            .map_err(|error| {
                observe(&format!("component-{index}:security:error:{error:?}"));
                error
            })?;
            observe(&format!("component-{index}:security:ready"));
            let final_path = final_path_for_handle(handle.0).map_err(|error| {
                observe(&format!("component-{index}:final-path:error:{error:?}"));
                #[cfg(test)]
                eprintln!("launch root component {context}: final-path query failed: {error:?}");
                error
            })?;
            if !same_windows_path(candidate, &final_path) {
                #[cfg(test)]
                eprintln!("launch root component {context}: final path mismatch: {final_path:?}");
                return Err(BrokerFault::Denied);
            }
            #[cfg(test)]
            eprintln!("launch root component {context}: file info, ACL, and final path accepted");
            if index + 1 == candidates.len() {
                final_root = Some(final_path);
            }
            handles.push(handle);
        }
        observe("path-check:complete");
        let path = final_root.ok_or(BrokerFault::Denied)?;
        let normalized = windows_path_units(&path);
        if normalized.len() < 3 {
            #[cfg(test)]
            eprintln!("launch root final path too short: {path:?}");
            return Err(BrokerFault::Denied);
        }
        let drive_letter = (b'a' as u16..=b'z' as u16).contains(&normalized[0])
            || (b'A' as u16..=b'Z' as u16).contains(&normalized[0]);
        if !drive_letter || normalized[1] != b':' as u16 || normalized[2] != b'\\' as u16 {
            #[cfg(test)]
            eprintln!("launch root is not a local drive path: {path:?}");
            return Err(BrokerFault::Denied);
        }
        Ok(Self {
            path,
            _components: handles,
            workload_token,
            keeper_token: OnceLock::new(),
            #[cfg(test)]
            test_only_untrusted: false,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn validate_for_launch(&self) -> Result<(), BrokerFault> {
        if self.test_acl_bypass() {
            return Ok(());
        }
        let last = self
            ._components
            .len()
            .checked_sub(1)
            .ok_or(BrokerFault::Denied)?;
        let access_token = match self.workload_token.as_ref() {
            Some(token) => {
                validate_launch_token(token.handle(), Some(&token.restricting_sid), &mut |_| {})?
            }
            None => reject_privileged_inherited_token()?,
        };
        for (index, handle) in self._components.iter().enumerate() {
            let is_root = index == last;
            let context = format!("{} (retained component {index})", self.path.display());
            validate_directory_handle(
                handle.0,
                is_root,
                is_root,
                is_root,
                &context,
                access_token.0,
            )?;
            if is_root {
                let final_path = final_path_for_handle(handle.0).map_err(|error| {
                    #[cfg(test)]
                    eprintln!("launch root {context}: final-path query failed: {error:?}");
                    error
                })?;
                if !same_windows_path(&self.path, &final_path) {
                    #[cfg(test)]
                    eprintln!("launch root {context}: final path mismatch: {final_path:?}");
                    return Err(BrokerFault::Denied);
                }
            }
        }
        Ok(())
    }

    fn access_check_token(&self) -> Result<OwnedHandle, BrokerFault> {
        match self.workload_token.as_ref() {
            Some(token) => {
                validate_launch_token(token.handle(), Some(&token.restricting_sid), &mut |_| {})
            }
            None => reject_privileged_inherited_token(),
        }
    }

    fn test_acl_bypass(&self) -> bool {
        #[cfg(test)]
        {
            self.test_only_untrusted
        }
        #[cfg(not(test))]
        {
            false
        }
    }
}

/// Apply the service's protected launch-root ownership and access policy to an
/// existing local directory. The directory itself is updated by handle and
/// children are deliberately left to the package/fixture provisioner.
///
/// `service_account_name` must be the exact account name supplied to SCM. A
/// virtual service account is additionally bound to `service_name`; managed
/// service account syntax is validated by the service configuration loader.
pub fn provision_trusted_launch_root(
    path: impl AsRef<Path>,
    service_name: &str,
    service_account_name: &str,
) -> Result<(), BrokerFault> {
    let path = path.as_ref();
    if !path.is_absolute()
        || path.components().any(|part| {
            matches!(
                part,
                std::path::Component::CurDir | std::path::Component::ParentDir
            )
        })
    {
        return Err(launch_root_provision_error(
            "path validation",
            BrokerFault::Denied,
        ));
    }
    let workload_sid = WorkloadRestrictingSid::for_service_name(service_name)
        .map_err(|error| launch_root_provision_error("workload SID derivation", error))?;
    validate_service_account_binding(service_name, service_account_name)
        .map_err(|error| launch_root_provision_error("service account binding", error))?;
    if service_account_name.is_empty()
        || service_account_name.len() > 1024
        || service_account_name.contains('\0')
    {
        return Err(launch_root_provision_error(
            "service account validation",
            BrokerFault::Denied,
        ));
    }

    let wide_path = path
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let raw_handle = unsafe {
        CreateFileW(
            wide_path.as_ptr(),
            FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC | WRITE_OWNER,
            FILE_SHARE_READ,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if raw_handle.is_null() || raw_handle == -1isize as HANDLE {
        let error = unsafe { GetLastError() };
        return Err(launch_root_provision_win32_error(
            "open launch-root handle",
            error,
        ));
    }
    let root_handle = OwnedHandle(raw_handle);
    let mut information: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    if unsafe { GetFileInformationByHandle(root_handle.0, &mut information) } == 0 {
        let error = unsafe { GetLastError() };
        return Err(launch_root_provision_win32_error(
            "query launch-root handle",
            error,
        ));
    }
    if information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
        || information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(launch_root_provision_error(
            "launch-root directory/reparse validation",
            BrokerFault::Denied,
        ));
    }
    let final_path = final_path_for_handle(root_handle.0)
        .map_err(|error| launch_root_provision_error("resolve final path", error))?;
    if !same_windows_path(path, &final_path) || !is_local_drive_path(&final_path) {
        return Err(launch_root_provision_error(
            "local final-path validation",
            BrokerFault::Denied,
        ));
    }

    let service_sid = lookup_service_account_sid(service_name, service_account_name)
        .map_err(|error| launch_root_provision_error("service account SID lookup", error))?;
    let service_sid_text = sid_to_string(service_sid.as_ptr().cast_mut().cast())
        .map_err(|error| launch_root_provision_error("service SID formatting", error))?;
    let workload_sid_text = workload_sid.to_string();
    let sddl = trusted_launch_root_sddl(&service_sid_text, &workload_sid_text);
    let wide_sddl = sddl.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    let mut descriptor = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
        || descriptor.is_null()
    {
        if !descriptor.is_null() {
            unsafe { LocalFree(descriptor) };
        }
        let error = unsafe { GetLastError() };
        return Err(launch_root_provision_win32_error(
            "build launch-root security descriptor",
            error,
        ));
    }
    let descriptor = LocalSecurityDescriptor(descriptor);
    if unsafe { IsValidSecurityDescriptor(descriptor.0) } == 0 {
        return Err(launch_root_provision_error(
            "validate expected owner and DACL",
            BrokerFault::Denied,
        ));
    }
    let mut owner = null_mut();
    let mut owner_defaulted = 0;
    let mut present = 0;
    let mut dacl = null_mut();
    let mut dacl_defaulted = 0;
    if unsafe { GetSecurityDescriptorOwner(descriptor.0, &mut owner, &mut owner_defaulted) } == 0
        || owner.is_null()
        || unsafe {
            GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut dacl_defaulted)
        } == 0
        || present == 0
        || dacl.is_null()
        || unsafe { IsValidSid(owner) } == 0
        || unsafe { IsValidAcl(dacl) } == 0
        || copied_sid(owner)? != SYSTEM_SID
    {
        return Err(launch_root_provision_error(
            "validate protected DACL policy",
            BrokerFault::Denied,
        ));
    }
    let mut expected_control = 0u16;
    let mut revision = 0u32;
    if unsafe { GetSecurityDescriptorControl(descriptor.0, &mut expected_control, &mut revision) }
        == 0
        || expected_control & SE_DACL_PROTECTED == 0
    {
        return Err(BrokerFault::Denied);
    }

    let restore_privilege = TokenPrivilegeRestoreGuard::enable("SeRestorePrivilege")?;
    let status = unsafe {
        SetSecurityInfo(
            root_handle.0,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            owner,
            null_mut(),
            dacl,
            null_mut(),
        )
    };
    drop(restore_privilege);
    if status != 0 {
        return Err(launch_root_provision_win32_error(
            "apply owner and protected DACL",
            status,
        ));
    }

    verify_provisioned_launch_root_acl(root_handle.0, owner, dacl).map_err(|error| {
        launch_root_provision_error("verify owner and protected DACL readback", error)
    })
}

fn launch_root_provision_error(stage: &str, error: BrokerFault) -> BrokerFault {
    eprintln!("trusted launch-root provisioning failed at {stage}: {error:?}");
    error
}

fn launch_root_provision_win32_error(stage: &str, error: u32) -> BrokerFault {
    eprintln!("trusted launch-root provisioning failed at {stage}: Win32 {error}");
    map_win32_error(error)
}

/// Temporarily enables a privilege and restores its prior state on drop.
/// Setting the owner to SYSTEM requires SeRestorePrivilege when the installer
/// token does not itself contain SYSTEM.
struct TokenPrivilegeRestoreGuard {
    token: OwnedHandle,
    previous_state: TOKEN_PRIVILEGES,
}

impl TokenPrivilegeRestoreGuard {
    fn enable(name: &str) -> Result<Self, BrokerFault> {
        let mut token = null_mut();
        if unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,
                &mut token,
            )
        } == 0
            || token.is_null()
        {
            let error = unsafe { GetLastError() };
            return Err(launch_root_provision_win32_error(
                "open installer token for owner update",
                error,
            ));
        }
        let token = OwnedHandle(token);
        let wide_name = name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        let mut luid = windows_sys::Win32::Foundation::LUID {
            LowPart: 0,
            HighPart: 0,
        };
        if unsafe { LookupPrivilegeValueW(null(), wide_name.as_ptr(), &mut luid) } == 0 {
            let error = unsafe { GetLastError() };
            return Err(launch_root_provision_win32_error(
                "resolve installer owner privilege",
                error,
            ));
        }
        let requested = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: windows_sys::Win32::Security::SE_PRIVILEGE_ENABLED,
            }],
        };
        let mut previous_state: TOKEN_PRIVILEGES = unsafe { zeroed() };
        let mut previous_state_bytes = 0u32;
        unsafe { SetLastError(0) };
        if unsafe {
            AdjustTokenPrivileges(
                token.0,
                0,
                &requested,
                size_of::<TOKEN_PRIVILEGES>() as u32,
                &mut previous_state,
                &mut previous_state_bytes,
            )
        } == 0
            || unsafe { GetLastError() } != 0
        {
            let error = unsafe { GetLastError() };
            return Err(launch_root_provision_win32_error(
                "enable installer owner privilege",
                error,
            ));
        }
        let expected_previous_bytes = std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges)
            + (previous_state.PrivilegeCount as usize) * size_of::<LUID_AND_ATTRIBUTES>();
        let guard = Self {
            token,
            previous_state,
        };
        if previous_state.PrivilegeCount > 1
            || (previous_state_bytes as usize) < expected_previous_bytes
        {
            drop(guard);
            return Err(launch_root_provision_error(
                "validate installer privilege previous state",
                BrokerFault::Denied,
            ));
        }
        Ok(guard)
    }
}

impl Drop for TokenPrivilegeRestoreGuard {
    fn drop(&mut self) {
        if self.previous_state.PrivilegeCount == 0 {
            return;
        }
        unsafe { SetLastError(0) };
        if unsafe {
            AdjustTokenPrivileges(
                self.token.0,
                0,
                &self.previous_state,
                0,
                null_mut(),
                null_mut(),
            )
        } == 0
            || unsafe { GetLastError() } != 0
        {
            let error = unsafe { GetLastError() };
            eprintln!(
                "trusted launch-root provisioning failed to restore installer privilege state: Win32 {error}"
            );
        }
    }
}

fn validate_service_account_binding(
    service_name: &str,
    service_account_name: &str,
) -> Result<(), BrokerFault> {
    let prefix = "NT SERVICE\\";
    if service_account_name
        .get(..prefix.len())
        .is_some_and(|value| value.eq_ignore_ascii_case(prefix))
        && !service_account_name.eq_ignore_ascii_case(&format!("{prefix}{service_name}"))
    {
        return Err(BrokerFault::Denied);
    }
    Ok(())
}

fn service_account_sid_type_is_valid(
    service_name: &str,
    account_name: &str,
    account_use: SID_NAME_USE,
) -> bool {
    let is_virtual_service_account = account_name
        .get(.."NT SERVICE\\".len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("NT SERVICE\\"));
    if is_virtual_service_account {
        // Windows resolves `NT SERVICE\\<name>` to a service SID, which
        // LookupAccountNameW classifies as a well-known group SID.
        account_name.eq_ignore_ascii_case(&format!(r"NT SERVICE\{service_name}"))
            && account_use == SidTypeWellKnownGroup
    } else {
        account_use == SidTypeUser
    }
}

fn trusted_launch_root_sddl(service_sid: &str, workload_sid: &str) -> String {
    format!(
        "O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;{service_sid})(A;;0x000000a0;;;{workload_sid})"
    )
}

fn is_local_drive_path(path: &Path) -> bool {
    let normalized = windows_path_units(path);
    normalized.len() >= 3
        && ((b'a' as u16..=b'z' as u16).contains(&normalized[0])
            || (b'A' as u16..=b'Z' as u16).contains(&normalized[0]))
        && normalized[1] == b':' as u16
        && normalized[2] == b'\\' as u16
}

fn lookup_service_account_sid(
    service_name: &str,
    account_name: &str,
) -> Result<AlignedSid, BrokerFault> {
    let wide_name = account_name
        .encode_utf16()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let mut sid_length = 0u32;
    let mut domain_length = 0u32;
    let mut account_use: SID_NAME_USE = 0;
    let first = unsafe {
        LookupAccountNameW(
            null(),
            wide_name.as_ptr(),
            null_mut(),
            &mut sid_length,
            null_mut(),
            &mut domain_length,
            &mut account_use,
        )
    };
    let first_error = unsafe { GetLastError() };
    if first != 0 || first_error != ERROR_INSUFFICIENT_BUFFER {
        eprintln!(
            "trusted launch-root service SID lookup sizing rejected: success={} win32={} sid_length={} domain_length={} account_use={account_use}",
            first != 0,
            first_error,
            sid_length,
            domain_length
        );
        return Err(BrokerFault::Denied);
    }
    if !(8..=SECURITY_MAX_SID_SIZE).contains(&sid_length) || domain_length > 1024 {
        eprintln!(
            "trusted launch-root service SID lookup lengths rejected: sid_length={} domain_length={}",
            sid_length, domain_length
        );
        return Err(BrokerFault::Denied);
    }
    let mut sid = AlignedSid(vec![0u64; (sid_length as usize).div_ceil(size_of::<u64>())]);
    let mut domain = vec![0u16; domain_length.max(1) as usize];
    let mut actual_sid_length = sid_length;
    let mut actual_domain_length = domain_length;
    let mut account_use: SID_NAME_USE = 0;
    let lookup_succeeded = unsafe {
        LookupAccountNameW(
            null(),
            wide_name.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut actual_sid_length,
            domain.as_mut_ptr(),
            &mut actual_domain_length,
            &mut account_use,
        )
    } != 0;
    let lookup_error = if lookup_succeeded {
        0
    } else {
        unsafe { GetLastError() }
    };
    if !lookup_succeeded
        || actual_sid_length != sid_length
        || actual_domain_length > domain_length
        || !service_account_sid_type_is_valid(service_name, account_name, account_use)
        || unsafe { IsValidSid(sid.as_ptr().cast_mut().cast()) } == 0
        || unsafe { GetLengthSid(sid.as_ptr().cast_mut().cast()) } != actual_sid_length
    {
        eprintln!(
            "trusted launch-root service SID lookup result rejected: success={} win32={} sid_length={}/{} domain_length={}/{} account_use={} account_name_matches_service={}",
            lookup_succeeded,
            lookup_error,
            actual_sid_length,
            sid_length,
            actual_domain_length,
            domain_length,
            account_use,
            account_name.eq_ignore_ascii_case(&format!(r"NT SERVICE\{service_name}"))
        );
        return Err(BrokerFault::Denied);
    }
    Ok(sid)
}

struct AlignedSid(Vec<u64>);

impl AlignedSid {
    fn as_ptr(&self) -> *const core::ffi::c_void {
        self.0.as_ptr().cast()
    }

    fn as_mut_ptr(&mut self) -> *mut core::ffi::c_void {
        self.0.as_mut_ptr().cast()
    }
}

fn sid_to_string(sid: *mut core::ffi::c_void) -> Result<String, BrokerFault> {
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return Err(BrokerFault::Denied);
    }
    let mut text = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 || text.is_null() {
        return Err(win32_failure("ConvertSidToStringSidW(service account)"));
    }
    let result = unsafe {
        let mut length = 0usize;
        while length < 256 && *text.add(length) != 0 {
            length += 1;
        }
        if length == 0 || length == 256 {
            Err(BrokerFault::Denied)
        } else {
            String::from_utf16(std::slice::from_raw_parts(text, length))
                .map_err(|_| BrokerFault::Denied)
        }
    };
    unsafe { LocalFree(text.cast()) };
    result
}

fn verify_provisioned_launch_root_acl(
    handle: HANDLE,
    expected_owner: *mut core::ffi::c_void,
    expected_dacl: *mut ACL,
) -> Result<(), BrokerFault> {
    let mut owner = null_mut();
    let mut group = null_mut();
    let mut dacl = null_mut();
    let mut descriptor = null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT as u32,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            &mut group,
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 || descriptor.is_null() {
        return Err(launch_root_provision_win32_error(
            "read back launch-root security descriptor",
            status,
        ));
    }
    let descriptor = LocalSecurityDescriptor(descriptor);
    if unsafe { IsValidSecurityDescriptor(descriptor.0) } == 0
        || owner.is_null()
        || group.is_null()
        || dacl.is_null()
        || unsafe { IsValidAcl(dacl) } == 0
    {
        return Err(launch_root_provision_error(
            "validate returned security descriptor",
            BrokerFault::Denied,
        ));
    }
    if copied_sid(owner)? != copied_sid(expected_owner)? {
        return Err(launch_root_provision_error(
            "compare returned owner SID",
            BrokerFault::Denied,
        ));
    }
    let actual_acl = sorted_acl_ace_bytes(dacl)
        .map_err(|error| launch_root_provision_error("read back DACL bytes", error))?;
    let expected_acl = sorted_acl_ace_bytes(expected_dacl)
        .map_err(|error| launch_root_provision_error("read expected DACL bytes", error))?;
    // The desired policy contains only allow ACEs, whose relative order does
    // not change access. Compare the exact ACE multiset while allowing Windows
    // to canonicalize the order in its on-disk ACL representation.
    if actual_acl != expected_acl {
        eprintln!(
            "trusted launch-root provisioning DACL ACE readback mismatch: actual={:?} expected={:?}",
            actual_acl
                .iter()
                .map(|ace| ace.iter().map(|byte| format!("{byte:02x}")).collect::<String>())
                .collect::<Vec<_>>(),
            expected_acl
                .iter()
                .map(|ace| ace.iter().map(|byte| format!("{byte:02x}")).collect::<String>())
                .collect::<Vec<_>>()
        );
        return Err(BrokerFault::Denied);
    }
    let mut control = 0u16;
    let mut revision = 0u32;
    if unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) } == 0
        || control & SE_DACL_PROTECTED == 0
    {
        return Err(launch_root_provision_error(
            "verify protected DACL readback",
            BrokerFault::Denied,
        ));
    }
    Ok(())
}

fn sorted_acl_ace_bytes(acl: *mut ACL) -> Result<Vec<Vec<u8>>, BrokerFault> {
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    let file_mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: 0x001f01ff,
    };
    if acl.is_null() || unsafe { IsValidAcl(acl) } == 0 {
        return Err(BrokerFault::Denied);
    }
    let mut info: ACL_SIZE_INFORMATION = unsafe { zeroed() };
    if unsafe {
        GetAclInformation(
            acl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
        || info.AclBytesInUse < size_of::<ACL>() as u32
        || info.AclBytesInUse > unsafe { u32::from((*acl).AclSize) }
        || info.AceCount > 16
    {
        return Err(BrokerFault::Denied);
    }
    let mut entries = Vec::with_capacity(info.AceCount as usize);
    for index in 0..info.AceCount {
        let mut ace = null_mut();
        if unsafe { GetAce(acl, index, &mut ace) } == 0 || ace.is_null() {
            return Err(BrokerFault::Denied);
        }
        let header = unsafe { &*ace.cast::<ACE_HEADER>() };
        let size = usize::from(header.AceSize);
        // Order is irrelevant only for the generated allow-only policy. Keep
        // that premise enforced here so adding a deny ACE cannot silently make
        // the sorted comparison accept a different access policy.
        if header.AceType != ACCESS_ALLOWED_ACE_TYPE as u8
            || size < std::mem::offset_of!(ACCESS_ALLOWED_ACE, Mask) + size_of::<u32>()
        {
            return Err(BrokerFault::Denied);
        }
        let mut bytes = unsafe { std::slice::from_raw_parts(ace.cast::<u8>(), size).to_vec() };
        let normalized_ace = bytes.as_mut_ptr().cast::<ACCESS_ALLOWED_ACE>();
        let mut mask = unsafe { (*normalized_ace).Mask };
        unsafe { MapGenericMask(&mut mask, &file_mapping) };
        unsafe { (*normalized_ace).Mask = mask };
        entries.push(bytes);
    }
    entries.sort_unstable();
    Ok(entries)
}

fn reject_privileged_inherited_token() -> Result<OwnedHandle, BrokerFault> {
    reject_privileged_inherited_token_with_observer(&mut |_| {})
}

fn reject_privileged_inherited_token_with_observer(
    observe: &mut impl FnMut(&str),
) -> Result<OwnedHandle, BrokerFault> {
    let mut process_token = null_mut();
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_DUPLICATE,
            &mut process_token,
        )
    } == 0
        || process_token.is_null()
    {
        return Err(win32_failure("OpenProcessToken"));
    }
    let process_token = OwnedHandle(process_token);
    #[cfg(test)]
    eprintln!("launch token stage: OpenProcessToken succeeded");
    validate_launch_token(process_token.0, None, observe)
}

fn validate_launch_token(
    token_handle: HANDLE,
    expected_restricting_sid: Option<&WorkloadRestrictingSid>,
    observe: &mut impl FnMut(&str),
) -> Result<OwnedHandle, BrokerFault> {
    let require_restricted = expected_restricting_sid.is_some();
    let is_restricted = unsafe { IsTokenRestricted(token_handle) } != 0;
    if require_restricted && !is_restricted {
        return Err(BrokerFault::Denied);
    }
    if let Some(expected_sid) = expected_restricting_sid {
        if !has_expected_restricting_sid(token_handle, expected_sid)? {
            return Err(BrokerFault::Denied);
        }
    }
    // TokenElevation applies to a primary token. Inspect the primary token
    // that process creation will inherit, then duplicate it only for AccessCheck.
    let user = token_information(token_handle, TokenUser)?;
    #[cfg(test)]
    eprintln!("launch token stage: TokenUser queried");
    if user.byte_len < size_of::<TOKEN_USER>() {
        return Err(BrokerFault::Denied);
    }
    let user = unsafe { &*user.words.as_ptr().cast::<TOKEN_USER>() };
    let user_sid = user.User.Sid;
    if user_sid.is_null() || unsafe { IsValidSid(user_sid) } == 0 {
        return Err(BrokerFault::Denied);
    }
    let user_sid = copied_sid(user_sid)?;
    if user_sid == SYSTEM_SID || user_sid == ADMINISTRATORS_SID {
        return Err(BrokerFault::Denied);
    }

    let groups = token_information(token_handle, TokenGroups)?;
    #[cfg(test)]
    eprintln!("launch token stage: TokenGroups queried");
    if groups.byte_len
        < std::mem::offset_of!(TOKEN_GROUPS, Groups)
            + size_of::<windows_sys::Win32::Security::SID_AND_ATTRIBUTES>()
    {
        return Err(BrokerFault::Denied);
    }
    let count = unsafe { *(groups.words.as_ptr().cast::<u32>()) } as usize;
    let group_bytes = count
        .checked_mul(size_of::<windows_sys::Win32::Security::SID_AND_ATTRIBUTES>())
        .and_then(|length| std::mem::offset_of!(TOKEN_GROUPS, Groups).checked_add(length))
        .ok_or(BrokerFault::Denied)?;
    if group_bytes > groups.byte_len {
        return Err(BrokerFault::Denied);
    }
    let first = unsafe {
        groups
            .words
            .as_ptr()
            .cast::<u8>()
            .add(std::mem::offset_of!(TOKEN_GROUPS, Groups))
    };
    for index in 0..count {
        let group = unsafe {
            &*first
                .add(index * size_of::<windows_sys::Win32::Security::SID_AND_ATTRIBUTES>())
                .cast::<windows_sys::Win32::Security::SID_AND_ATTRIBUTES>()
        };
        if group.Sid.is_null() || unsafe { IsValidSid(group.Sid) } == 0 {
            return Err(BrokerFault::Denied);
        }
        if group.Attributes & 0x0000_0004 != 0 && copied_sid(group.Sid)? == ADMINISTRATORS_SID {
            return Err(BrokerFault::Denied);
        }
    }

    let elevation = token_information(token_handle, TokenElevation)?;
    #[cfg(test)]
    eprintln!("launch token stage: TokenElevation queried");
    if elevation.byte_len < size_of::<TOKEN_ELEVATION>() {
        return Err(BrokerFault::Denied);
    }
    let elevation = unsafe { &*elevation.words.as_ptr().cast::<TOKEN_ELEVATION>() };

    let privilege_information = token_information(token_handle, TokenPrivileges)?;
    #[cfg(test)]
    eprintln!("launch token stage: TokenPrivileges queried");
    if privilege_information.byte_len < std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges) {
        return Err(BrokerFault::Denied);
    }
    let privileges = unsafe {
        &*privilege_information
            .words
            .as_ptr()
            .cast::<TOKEN_PRIVILEGES>()
    };
    let privilege_count = privileges.PrivilegeCount as usize;
    let privilege_bytes = privilege_count
        .checked_mul(size_of::<LUID_AND_ATTRIBUTES>())
        .and_then(|length| std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges).checked_add(length))
        .ok_or(BrokerFault::Denied)?;
    if privilege_bytes > privilege_information.byte_len {
        return Err(BrokerFault::Denied);
    }
    let privileges =
        unsafe { std::slice::from_raw_parts(privileges.Privileges.as_ptr(), privilege_count) };
    let privilege_records = privileges
        .iter()
        .map(|privilege| {
            (
                privilege.Luid.LowPart,
                privilege.Luid.HighPart,
                privilege.Attributes,
            )
        })
        .collect::<Vec<_>>();
    let policy = validate_launch_token_privileges(
        elevation.TokenIsElevated != 0 && !is_restricted,
        &privilege_records,
    );
    observe(&format!(
        "token-policy:elevated={}:restricted={is_restricted}:privileges={privilege_records:?}:result={policy:?}",
        elevation.TokenIsElevated,
    ));
    #[cfg(test)]
    eprintln!(
        "launch token policy: elevation={}, privilege LUIDs={:?}, result={policy:?}",
        elevation.TokenIsElevated,
        privilege_records
            .iter()
            .map(|(low, high, attributes)| (low, high, attributes))
            .collect::<Vec<_>>()
    );
    policy?;
    let mut token = null_mut();
    if unsafe { DuplicateToken(token_handle, SecurityImpersonation, &mut token) } == 0
        || token.is_null()
    {
        return Err(win32_failure("DuplicateToken"));
    }
    let token = OwnedHandle(token);
    #[cfg(test)]
    eprintln!("launch token stage: DuplicateToken succeeded");
    Ok(token)
}

fn has_expected_restricting_sid(
    token: HANDLE,
    expected_sid: &WorkloadRestrictingSid,
) -> Result<bool, BrokerFault> {
    has_restricting_sid_bytes(token, expected_sid.as_bytes())
}

#[cfg(debug_assertions)]
fn has_restriction_probe_sid(token: HANDLE, expected_sid: &[u8]) -> Result<bool, BrokerFault> {
    has_restricting_sid_bytes(token, expected_sid)
}

#[cfg(debug_assertions)]
fn restriction_sid_summary(token: HANDLE) -> Result<String, BrokerFault> {
    let restricted = token_information(token, TokenRestrictedSids)?;
    if restricted.byte_len < std::mem::offset_of!(TOKEN_GROUPS, Groups) {
        return Err(BrokerFault::Denied);
    }
    let count = unsafe { *(restricted.words.as_ptr().cast::<u32>()) } as usize;
    let bytes = count
        .checked_mul(size_of::<SID_AND_ATTRIBUTES>())
        .and_then(|length| std::mem::offset_of!(TOKEN_GROUPS, Groups).checked_add(length))
        .ok_or(BrokerFault::Denied)?;
    if bytes > restricted.byte_len || count > 4096 {
        return Err(BrokerFault::Denied);
    }
    let first = unsafe {
        restricted
            .words
            .as_ptr()
            .cast::<u8>()
            .add(std::mem::offset_of!(TOKEN_GROUPS, Groups))
    };
    let mut entries = Vec::with_capacity(count);
    for index in 0..count {
        let entry = unsafe {
            &*first
                .add(index * size_of::<SID_AND_ATTRIBUTES>())
                .cast::<SID_AND_ATTRIBUTES>()
        };
        if entry.Sid.is_null() || unsafe { IsValidSid(entry.Sid) } == 0 {
            return Err(BrokerFault::Denied);
        }
        let sid = copied_sid(entry.Sid)?
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        entries.push(format!("{sid}:{:#010x}", entry.Attributes));
    }
    Ok(entries.join(","))
}

fn has_restricting_sid_bytes(token: HANDLE, expected_sid: &[u8]) -> Result<bool, BrokerFault> {
    let restricted = token_information(token, TokenRestrictedSids)?;
    if restricted.byte_len < std::mem::offset_of!(TOKEN_GROUPS, Groups) {
        return Err(BrokerFault::Denied);
    }
    let count = unsafe { *(restricted.words.as_ptr().cast::<u32>()) } as usize;
    let bytes = count
        .checked_mul(size_of::<SID_AND_ATTRIBUTES>())
        .and_then(|length| std::mem::offset_of!(TOKEN_GROUPS, Groups).checked_add(length))
        .ok_or(BrokerFault::Denied)?;
    if bytes > restricted.byte_len || count > 4096 {
        return Err(BrokerFault::Denied);
    }
    let first = unsafe {
        restricted
            .words
            .as_ptr()
            .cast::<u8>()
            .add(std::mem::offset_of!(TOKEN_GROUPS, Groups))
    };
    for index in 0..count {
        let entry = unsafe {
            &*first
                .add(index * size_of::<SID_AND_ATTRIBUTES>())
                .cast::<SID_AND_ATTRIBUTES>()
        };
        if entry.Sid.is_null() || unsafe { IsValidSid(entry.Sid) } == 0 {
            return Err(BrokerFault::Denied);
        }
        if entry.Attributes & 0x0000_0004 != 0 && copied_sid(entry.Sid)? == expected_sid {
            return Ok(true);
        }
    }
    Ok(false)
}

fn token_contains_sid(
    token: HANDLE,
    expected_sid: &WorkloadRestrictingSid,
) -> Result<bool, BrokerFault> {
    let user = token_information(token, TokenUser)?;
    if user.byte_len < size_of::<TOKEN_USER>() {
        return Err(BrokerFault::Denied);
    }
    let user = unsafe { &*user.words.as_ptr().cast::<TOKEN_USER>() };
    if user.User.Sid.is_null() || unsafe { IsValidSid(user.User.Sid) } == 0 {
        return Err(BrokerFault::Denied);
    }
    if copied_sid(user.User.Sid)? == expected_sid.as_bytes() {
        return Ok(true);
    }

    let groups = token_information(token, TokenGroups)?;
    if groups.byte_len < std::mem::offset_of!(TOKEN_GROUPS, Groups) {
        return Err(BrokerFault::Denied);
    }
    let count = unsafe { *(groups.words.as_ptr().cast::<u32>()) } as usize;
    let bytes = count
        .checked_mul(size_of::<SID_AND_ATTRIBUTES>())
        .and_then(|length| std::mem::offset_of!(TOKEN_GROUPS, Groups).checked_add(length))
        .ok_or(BrokerFault::Denied)?;
    if bytes > groups.byte_len || count > 4096 {
        return Err(BrokerFault::Denied);
    }
    let first = unsafe {
        groups
            .words
            .as_ptr()
            .cast::<u8>()
            .add(std::mem::offset_of!(TOKEN_GROUPS, Groups))
    };
    for index in 0..count {
        let entry = unsafe {
            &*first
                .add(index * size_of::<SID_AND_ATTRIBUTES>())
                .cast::<SID_AND_ATTRIBUTES>()
        };
        if entry.Sid.is_null() || unsafe { IsValidSid(entry.Sid) } == 0 {
            return Err(BrokerFault::Denied);
        }
        if copied_sid(entry.Sid)? == expected_sid.as_bytes() {
            return Ok(true);
        }
    }
    Ok(false)
}

impl std::fmt::Display for WorkloadRestrictingSid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let authority = self.0[2..8]
            .iter()
            .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
        write!(f, "S-{}-{authority}", self.0[0])?;
        for index in 0..usize::from(self.0[1]) {
            let offset = 8 + index * size_of::<u32>();
            let sub_authority = u32::from_le_bytes(
                self.0[offset..offset + size_of::<u32>()]
                    .try_into()
                    .map_err(|_| std::fmt::Error)?,
            );
            write!(f, "-{sub_authority}")?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C, align(4))]
struct WorkloadKeeperSid([u8; SECURITY_MAX_SID_SIZE as usize]);

#[derive(Clone, Copy)]
#[repr(C, align(4))]
struct BuiltinUsersSid([u8; 16]);

#[derive(Clone, Copy)]
#[repr(C, align(4))]
struct NtAuthorityRestrictedSid([u8; 12]);

impl BuiltinUsersSid {
    const fn new() -> Self {
        // S-1-5-32-545 (BUILTIN\\Users).
        Self([1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 33, 2, 0, 0])
    }

    fn as_ptr(&self) -> *mut core::ffi::c_void {
        self.0.as_ptr().cast_mut().cast()
    }
}

impl NtAuthorityRestrictedSid {
    const fn new() -> Self {
        // S-1-5-12 (NT AUTHORITY\\RESTRICTED).
        Self([1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0])
    }

    fn as_ptr(&self) -> *mut core::ffi::c_void {
        self.0.as_ptr().cast_mut().cast()
    }
}

impl WorkloadKeeperSid {
    fn for_service_name(service_name: &str) -> Result<Self, BrokerFault> {
        if service_name.is_empty()
            || service_name.len() > 256
            || !service_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(BrokerFault::Denied);
        }
        let normalized = service_name.to_ascii_lowercase();
        let mut hash = Sha256::new();
        hash.update(b"org.ozma.workload-job-keeper-sid.v1\0");
        hash.update(normalized.as_bytes());
        let digest = hash.finalize();
        let authorities = [
            2,
            u32::from_be_bytes(digest[0..4].try_into().map_err(|_| BrokerFault::Denied)?),
            u32::from_be_bytes(digest[4..8].try_into().map_err(|_| BrokerFault::Denied)?),
            u32::from_be_bytes(digest[8..12].try_into().map_err(|_| BrokerFault::Denied)?),
        ];
        let mut sid = Self([0; SECURITY_MAX_SID_SIZE as usize]);
        sid.0[0] = 1;
        sid.0[1] = authorities.len() as u8;
        sid.0[2..8].copy_from_slice(&OZMA_WORKLOAD_SID_AUTHORITY);
        for (index, authority) in authorities.iter().enumerate() {
            let offset = 8 + index * 4;
            sid.0[offset..offset + 4].copy_from_slice(&authority.to_le_bytes());
        }
        if unsafe { IsValidSid(sid.as_ptr()) } == 0 {
            return Err(BrokerFault::Denied);
        }
        Ok(sid)
    }
    fn as_bytes(&self) -> &[u8] {
        &self.0[..8 + usize::from(self.0[1]) * 4]
    }
    fn as_ptr(&self) -> *mut core::ffi::c_void {
        self.0.as_ptr().cast_mut().cast()
    }
}

impl std::fmt::Display for WorkloadKeeperSid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let authority = self.0[2..8]
            .iter()
            .fold(0u64, |v, b| (v << 8) | u64::from(*b));
        write!(f, "S-{}-{authority}", self.0[0])?;
        for index in 0..usize::from(self.0[1]) {
            let offset = 8 + index * 4;
            write!(
                f,
                "-{}",
                u32::from_le_bytes(
                    self.0[offset..offset + 4]
                        .try_into()
                        .map_err(|_| std::fmt::Error)?
                )
            )?;
        }
        Ok(())
    }
}

struct RestrictedJobKeeperToken {
    token: OwnedHandle,
}

impl RestrictedJobKeeperToken {
    fn from_current_process(sid: WorkloadKeeperSid) -> Result<Self, BrokerFault> {
        let mut source = null_mut();
        if unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_DUPLICATE,
                &mut source,
            )
        } == 0
            || source.is_null()
        {
            return Err(win32_failure("OpenProcessToken(job keeper)"));
        }
        let source = OwnedHandle(source);
        if unsafe { IsTokenRestricted(source.0) } != 0 {
            #[cfg(test)]
            eprintln!("job keeper token stage=source-restricted");
            return Err(BrokerFault::Denied);
        }
        let users_sid = BuiltinUsersSid::new();
        let restricted_sid = NtAuthorityRestrictedSid::new();
        let attrs = [
            SID_AND_ATTRIBUTES {
                Sid: users_sid.as_ptr(),
                Attributes: 0,
            },
            SID_AND_ATTRIBUTES {
                Sid: restricted_sid.as_ptr(),
                Attributes: 0,
            },
            SID_AND_ATTRIBUTES {
                Sid: sid.as_ptr(),
                Attributes: 0,
            },
        ];
        let mut restricted = null_mut();
        if unsafe {
            CreateRestrictedToken(
                source.0,
                DISABLE_MAX_PRIVILEGE,
                0,
                null(),
                0,
                null(),
                attrs.len() as u32,
                attrs.as_ptr(),
                &mut restricted,
            )
        } == 0
            || restricted.is_null()
        {
            #[cfg(test)]
            eprintln!("job keeper token stage=create-restricted failed");
            return Err(win32_failure("CreateRestrictedToken(job keeper)"));
        }
        let restricted = OwnedHandle(restricted);
        let mut primary = null_mut();
        if unsafe {
            DuplicateTokenEx(
                restricted.0,
                TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY,
                null(),
                SecurityImpersonation,
                TokenPrimary,
                &mut primary,
            )
        } == 0
            || primary.is_null()
        {
            #[cfg(test)]
            eprintln!("job keeper token stage=duplicate-primary failed");
            return Err(win32_failure("DuplicateTokenEx(job keeper)"));
        }
        let token = OwnedHandle(primary);
        if unsafe { IsTokenRestricted(token.0) } == 0 {
            #[cfg(test)]
            eprintln!("job keeper token stage=restricted-check failed");
            return Err(BrokerFault::Denied);
        }
        if !has_expected_keeper_sid(token.0, &sid)? {
            #[cfg(test)]
            eprintln!("job keeper token stage=restricted-sid missing expected={sid}");
            return Err(BrokerFault::Denied);
        }
        Ok(Self { token })
    }
}

fn has_expected_keeper_sid(
    token: HANDLE,
    expected: &WorkloadKeeperSid,
) -> Result<bool, BrokerFault> {
    let groups = token_information(token, TokenRestrictedSids)?;
    if groups.byte_len < std::mem::offset_of!(TOKEN_GROUPS, Groups) {
        #[cfg(test)]
        eprintln!(
            "job keeper token stage=restricted-groups header-too-short bytes={}",
            groups.byte_len
        );
        return Err(BrokerFault::Denied);
    }
    let raw = unsafe { &*groups.words.as_ptr().cast::<TOKEN_GROUPS>() };
    let count = raw.GroupCount as usize;
    let header_bytes = std::mem::offset_of!(TOKEN_GROUPS, Groups);
    let required_bytes = count
        .checked_mul(size_of::<SID_AND_ATTRIBUTES>())
        .and_then(|bytes| header_bytes.checked_add(bytes))
        .ok_or(BrokerFault::Denied)?;
    if required_bytes > groups.byte_len {
        #[cfg(test)]
        eprintln!(
            "job keeper token stage=restricted-groups truncated bytes={} count={count} required={required_bytes}",
            groups.byte_len
        );
        return Err(BrokerFault::Denied);
    }
    #[cfg(test)]
    eprintln!(
        "job keeper token stage=restricted-groups bytes={} count={count} required={required_bytes}",
        groups.byte_len
    );
    let first = unsafe {
        groups
            .words
            .as_ptr()
            .cast::<u8>()
            .add(header_bytes)
            .cast::<SID_AND_ATTRIBUTES>()
    };
    for index in 0..count {
        let item = unsafe { &*first.add(index) };
        let valid = !item.Sid.is_null() && unsafe { IsValidSid(item.Sid) } != 0;
        if !valid {
            #[cfg(test)]
            eprintln!(
                "job keeper token stage=restricted-groups invalid-sid index={index} null={}",
                item.Sid.is_null()
            );
            return Err(BrokerFault::Denied);
        }
        let sid = match copied_sid(item.Sid) {
            Ok(sid) => sid,
            Err(error) => {
                #[cfg(test)]
                eprintln!(
                    "job keeper token stage=restricted-groups copy-sid index={index} fault={error:?}"
                );
                return Err(error);
            }
        };
        if sid == expected.as_bytes() {
            return Ok(true);
        }
    }
    #[cfg(test)]
    eprintln!("job keeper token stage=restricted-groups expected-missing count={count}");
    Ok(false)
}

/// Accept only an unprivileged inherited token. A child can enable any
/// privilege still present in its inherited token, so this is an allowlist of
/// privileges that do not grant host authority, independent of enabled state.
/// Windows assigns a few non-authority privileges to ordinary Users tokens:
/// SeUndock (21), SeChangeNotify (23), SeIncreaseWorkingSet (33), and
/// SeTimeZone (34). These do not bypass the protected launch-root ACL or grant
/// token, backup, restore, or process-control authority. Removed privileges
/// are absent. SeShutdown is intentionally excluded because it lets a workload
/// shut down the host.
fn validate_launch_token_privileges(
    elevated: bool,
    privileges: &[(u32, i32, u32)],
) -> Result<(), BrokerFault> {
    if elevated {
        return Err(BrokerFault::Denied);
    }
    const ALLOWED_PRIVILEGE_LUIDS: &[(u32, i32)] = &[
        (21, 0), // SeUndockPrivilege
        (23, 0), // SeChangeNotifyPrivilege
        (33, 0), // SeIncreaseWorkingSetPrivilege
        (34, 0), // SeTimeZonePrivilege
    ];
    if privileges.iter().any(|(low, high, attributes)| {
        *attributes & windows_sys::Win32::Security::SE_PRIVILEGE_REMOVED == 0
            && !ALLOWED_PRIVILEGE_LUIDS.contains(&(*low, *high))
    }) {
        return Err(BrokerFault::Denied);
    }
    Ok(())
}

const SYSTEM_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
const ADMINISTRATORS_SID: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
const TRUSTED_INSTALLER_SID: [u8; 32] = [
    1, 6, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0, 181, 137, 251, 56, 25, 132, 194, 203, 92, 108, 35, 109,
    87, 0, 119, 110, 192, 2, 100, 135,
];

struct AlignedTokenInformation {
    words: Vec<u64>,
    byte_len: usize,
}

fn token_information(token: HANDLE, class: i32) -> Result<AlignedTokenInformation, BrokerFault> {
    let mut required = 0;
    let _initial_query = unsafe { GetTokenInformation(token, class, null_mut(), 0, &mut required) };
    if required == 0 || required > 1024 * 1024 {
        #[cfg(test)]
        eprintln!(
            "GetTokenInformation(class={class}) sizing failed: returned={}, required={required}, Win32={}",
            _initial_query,
            unsafe { GetLastError() }
        );
        return Err(BrokerFault::Denied);
    }
    let mut words = vec![0u64; (required as usize).div_ceil(size_of::<u64>())];
    let mut written = 0;
    if unsafe {
        GetTokenInformation(
            token,
            class,
            words.as_mut_ptr().cast(),
            required,
            &mut written,
        )
    } == 0
        || written > required
    {
        let class_name = if class == TokenUser {
            "GetTokenInformation(TokenUser)"
        } else if class == TokenGroups {
            "GetTokenInformation(TokenGroups)"
        } else if class == TokenElevation {
            "GetTokenInformation(TokenElevation)"
        } else if class == TokenPrivileges {
            "GetTokenInformation(TokenPrivileges)"
        } else if class == TokenRestrictedSids {
            "GetTokenInformation(TokenRestrictedSids)"
        } else {
            "GetTokenInformation(other class)"
        };
        let error = unsafe { GetLastError() };
        #[cfg(test)]
        eprintln!("{class_name} failed written={written} required={required} Win32={error}");
        #[cfg(not(test))]
        let _ = class_name;
        return Err(map_win32_error(error));
    }
    words.truncate((written as usize).div_ceil(size_of::<u64>()));
    Ok(AlignedTokenInformation {
        words,
        byte_len: written as usize,
    })
}

fn copied_sid(sid: *mut core::ffi::c_void) -> Result<Vec<u8>, BrokerFault> {
    let length = unsafe { windows_sys::Win32::Security::GetLengthSid(sid) } as usize;
    if length < 8 || length > 4096 || unsafe { IsValidSid(sid) } == 0 {
        return Err(BrokerFault::Denied);
    }
    let mut bytes = vec![0; length];
    if unsafe { CopySid(length as u32, bytes.as_mut_ptr().cast(), sid) } == 0 {
        return Err(win32_failure("CopySid"));
    }
    Ok(bytes)
}

fn open_directory_component(path: &Path) -> Result<OwnedHandle, BrokerFault> {
    let wide = path
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle.is_null() || handle == -1isize as HANDLE {
        let context = format!("CreateFileW directory {}", path.display());
        return Err(win32_failure(&context));
    }
    Ok(OwnedHandle(handle))
}

fn validate_directory_handle(
    handle: HANDLE,
    strict_content: bool,
    configured_root: bool,
    require_workload_access: bool,
    context: &str,
    access_token: HANDLE,
) -> Result<(), BrokerFault> {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        let error = unsafe { GetLastError() };
        #[cfg(test)]
        eprintln!("launch directory {context}: GetFileInformationByHandle failed Win32={error}");
        return Err(map_win32_error(error));
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
        || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        #[cfg(test)]
        eprintln!(
            "launch directory {context}: rejected attributes={:#010x}",
            info.dwFileAttributes
        );
        return Err(BrokerFault::Denied);
    }
    validate_handle_security(
        handle,
        true,
        strict_content,
        configured_root,
        require_workload_access,
        context,
        access_token,
        &mut |_| {},
    )
}

fn validate_handle_security(
    handle: HANDLE,
    directory: bool,
    strict_content: bool,
    configured_root: bool,
    require_workload_access: bool,
    context: &str,
    access_token: HANDLE,
    observe: &mut impl FnMut(&str),
) -> Result<(), BrokerFault> {
    let mut owner = null_mut();
    let mut group = null_mut();
    let mut dacl = null_mut();
    let mut descriptor = null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle,
            1, // SE_FILE_OBJECT
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            &mut group,
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 || descriptor.is_null() {
        #[cfg(test)]
        eprintln!(
            "launch object {context}: GetSecurityInfo failed status={status}, descriptor_null={}",
            descriptor.is_null()
        );
        return Err(BrokerFault::Denied);
    }
    struct Descriptor(*mut core::ffi::c_void);
    impl Drop for Descriptor {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }
    let _descriptor = Descriptor(descriptor);
    if unsafe { IsValidSecurityDescriptor(descriptor) } == 0
        || owner.is_null()
        || group.is_null()
        || dacl.is_null()
        || unsafe { IsValidAcl(dacl) } == 0
    {
        #[cfg(test)]
        eprintln!(
            "launch object {context}: invalid security descriptor (owner_null={}, group_null={}, dacl_null={})",
            owner.is_null(),
            group.is_null(),
            dacl.is_null()
        );
        return Err(BrokerFault::Denied);
    }
    let owner_sid = copied_sid(owner)?;
    let _group_sid = copied_sid(group)?;
    if configured_root && owner_sid != SYSTEM_SID && owner_sid != TRUSTED_INSTALLER_SID {
        #[cfg(test)]
        eprintln!("launch root {context}: rejected owner SID {owner_sid:02x?}");
        return Err(BrokerFault::Denied);
    }
    let mut present = 0;
    let mut descriptor_dacl = null_mut();
    let mut defaulted = 0;
    let dacl_success = unsafe {
        GetSecurityDescriptorDacl(
            descriptor,
            &mut present,
            &mut descriptor_dacl,
            &mut defaulted,
        )
    };
    if dacl_success == 0 || present == 0 || descriptor_dacl.is_null() {
        #[cfg(test)]
        eprintln!(
            "launch object {context}: missing DACL (api_success={}, present={present}, dacl_null={})",
            dacl_success != 0,
            descriptor_dacl.is_null()
        );
        return Err(BrokerFault::Denied);
    }
    validate_no_untrusted_mutation_aces(descriptor_dacl, directory, strict_content, context)?;
    let mut control = 0u16;
    let mut revision = 0u32;
    let control_success =
        unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) };
    if control_success == 0 || (configured_root && control & SE_DACL_PROTECTED == 0) {
        #[cfg(test)]
        eprintln!(
            "launch object {context}: invalid DACL protection success={}, control={control:#06x}, revision={revision}, configured_root={configured_root}, win32={}",
            control_success != 0,
            if control_success == 0 { unsafe { GetLastError() } } else { 0 }
        );
        return Err(BrokerFault::Denied);
    }

    // GetSecurityInfo returns a self-relative descriptor. AccessCheck requires
    // an absolute descriptor, so make an owned absolute copy while the source
    // descriptor is still alive.
    let absolute_descriptor = absolute_security_descriptor(descriptor, context)?;
    let mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: 0x001f_01ff,
    };
    if directory {
        if require_workload_access {
            // SeChangeNotify bypasses traversal on ancestors above the trusted
            // root. The root and every directory inside it still need explicit
            // restricted-token traversal and metadata access.
            for (stage, right) in [
                ("directory-traverse-access", FILE_TRAVERSE),
                ("directory-read-attributes-access", FILE_READ_ATTRIBUTES),
            ] {
                observe(&format!("{stage}:start"));
                check_access_granted(
                    absolute_descriptor.descriptor(),
                    access_token,
                    &mapping,
                    right,
                    context,
                )
                .map_err(|error| {
                    observe(&format!("{stage}:denied:{error:?}"));
                    error
                })?;
                observe(&format!("{stage}:ready"));
            }
        }
        let mut rights = vec![FILE_WRITE_ATTRIBUTES, DELETE, WRITE_DAC, WRITE_OWNER];
        if strict_content {
            rights.extend([FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY]);
        }
        rights.push(FILE_DELETE_CHILD);
        for right in rights {
            check_access_denied(
                absolute_descriptor.descriptor(),
                access_token,
                &mapping,
                right,
                context,
            )?;
        }
    } else {
        for (stage, right) in [
            ("image-read-access", FILE_READ_DATA),
            ("image-execute-access", FILE_EXECUTE),
        ] {
            observe(&format!("{stage}:start"));
            check_access_granted(
                absolute_descriptor.descriptor(),
                access_token,
                &mapping,
                right,
                context,
            )
            .map_err(|error| {
                observe(&format!("{stage}:denied:{error:?}"));
                error
            })?;
            observe(&format!("{stage}:ready"));
        }
        for right in [
            FILE_WRITE_DATA,
            FILE_APPEND_DATA,
            FILE_WRITE_EA,
            FILE_WRITE_ATTRIBUTES,
            DELETE,
            WRITE_DAC,
            WRITE_OWNER,
        ] {
            check_access_denied(
                absolute_descriptor.descriptor(),
                access_token,
                &mapping,
                right,
                context,
            )?;
        }
    }
    Ok(())
}

fn check_access_granted(
    descriptor: *mut core::ffi::c_void,
    token: HANDLE,
    mapping: &GENERIC_MAPPING,
    desired: u32,
    _context: &str,
) -> Result<(), BrokerFault> {
    let outcome = access_check_outcome(descriptor, token, mapping, desired);
    if !outcome.api_succeeded || !outcome.allowed {
        #[cfg(test)]
        eprintln!(
            "launch AccessCheck grant denied object={_context} desired={desired:#010x} api={} win32={} granted={:#010x} allowed={}",
            outcome.api_succeeded,
            outcome.error,
            outcome.granted,
            outcome.allowed
        );
        return Err(BrokerFault::Denied);
    }
    Ok(())
}

struct AccessCheckOutcome {
    api_succeeded: bool,
    allowed: bool,
    granted: u32,
    error: u32,
}

fn access_check_outcome(
    descriptor: *mut core::ffi::c_void,
    token: HANDLE,
    mapping: &GENERIC_MAPPING,
    desired: u32,
) -> AccessCheckOutcome {
    let mut mapped_desired = desired;
    unsafe { MapGenericMask(&mut mapped_desired, mapping) };
    let mut privilege_storage = [0u64; 64];
    let mut privilege_length = size_of_val(&privilege_storage) as u32;
    let mut granted = 0;
    let mut allowed = 0i32;
    unsafe { SetLastError(0) };
    let success = unsafe {
        AccessCheck(
            descriptor,
            token,
            mapped_desired,
            mapping,
            privilege_storage.as_mut_ptr().cast::<PRIVILEGE_SET>(),
            &mut privilege_length,
            &mut granted,
            &mut allowed,
        )
    };
    let error = if success == 0 {
        unsafe { GetLastError() }
    } else {
        0
    };
    #[cfg(test)]
    eprintln!(
        "launch AccessCheck desired={desired:#010x} mapped={mapped_desired:#010x} success={} win32={error} granted={granted:#010x} allowed={allowed}",
        success != 0
    );
    AccessCheckOutcome {
        api_succeeded: success != 0,
        allowed: allowed != 0,
        granted,
        error,
    }
}

#[cfg(debug_assertions)]
fn create_restriction_probe_token(
    source_primary_token: HANDLE,
    candidate_sids: &[&RestrictionProbeSid],
    expected_private_sid: &WorkloadRestrictingSid,
    candidate_name: &str,
    observe: &mut impl FnMut(&str),
) -> Result<CandidateRestrictionProbeToken, u32> {
    if candidate_sids.is_empty()
        || candidate_sids
            .iter()
            .any(|sid| unsafe { IsValidSid(sid.0.as_ptr().cast_mut().cast()) } == 0)
    {
        return Err(0);
    }
    let private_restriction = SID_AND_ATTRIBUTES {
        Sid: expected_private_sid.as_ptr(),
        Attributes: 0,
    };
    let restrictions = std::iter::once(private_restriction)
        .chain(candidate_sids.iter().map(|sid| SID_AND_ATTRIBUTES {
            Sid: sid.0.as_ptr().cast_mut().cast(),
            Attributes: 0,
        }))
        .collect::<Vec<_>>();
    let privileges = token_information(source_primary_token, TokenPrivileges)
        .map_err(|_| unsafe { GetLastError() })?;
    if privileges.byte_len < std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges) {
        return Err(0);
    }
    let raw = unsafe { &*privileges.words.as_ptr().cast::<TOKEN_PRIVILEGES>() };
    let privilege_count = raw.PrivilegeCount as usize;
    let privilege_bytes = privilege_count
        .checked_mul(size_of::<LUID_AND_ATTRIBUTES>())
        .and_then(|length| std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges).checked_add(length))
        .ok_or(0_u32)?;
    if privilege_bytes > privileges.byte_len {
        return Err(0);
    }
    let source_privileges =
        unsafe { std::slice::from_raw_parts(raw.Privileges.as_ptr(), privilege_count) };
    let delete_privileges = source_privileges
        .iter()
        .copied()
        .filter(|privilege| (privilege.Luid.LowPart, privilege.Luid.HighPart) != (23, 0))
        .collect::<Vec<_>>();
    let mut restricted_primary = null_mut();
    if unsafe {
        CreateRestrictedToken(
            source_primary_token,
            0,
            0,
            null(),
            delete_privileges.len() as u32,
            if delete_privileges.is_empty() {
                null()
            } else {
                delete_privileges.as_ptr()
            },
            restrictions.len() as u32,
            restrictions.as_ptr(),
            &mut restricted_primary,
        )
    } == 0
        || restricted_primary.is_null()
    {
        return Err(unsafe { GetLastError() });
    }
    let restricted_primary = OwnedHandle(restricted_primary);
    let summary = restriction_sid_summary(restricted_primary.0)
        .map(|summary| format!("entries={summary}"))
        .unwrap_or_else(|error| format!("error={error:?}"));
    observe(&format!(
        "process:create:system-dll-access:{candidate_name}:candidate-restricted-sids:{summary}"
    ));
    let private_sid_retained =
        has_expected_restricting_sid(restricted_primary.0, expected_private_sid)
            .map_err(|_| 3_u32)?;
    if !private_sid_retained {
        return Err(1);
    }
    for sid in candidate_sids {
        let candidate_sid_added =
            has_restriction_probe_sid(restricted_primary.0, sid.as_bytes()).map_err(|_| 4_u32)?;
        if !candidate_sid_added {
            return Err(2);
        }
    }
    let mut impersonation = null_mut();
    if unsafe {
        DuplicateToken(
            restricted_primary.0,
            SecurityImpersonation,
            &mut impersonation,
        )
    } == 0
        || impersonation.is_null()
    {
        return Err(unsafe { GetLastError() });
    }
    let mut launch_primary = null_mut();
    if unsafe {
        DuplicateTokenEx(
            restricted_primary.0,
            TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_PRIVILEGES,
            null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut launch_primary,
        )
    } == 0
        || launch_primary.is_null()
    {
        return Err(unsafe { GetLastError() });
    }
    Ok(CandidateRestrictionProbeToken {
        primary: OwnedHandle(launch_primary),
        impersonation: OwnedHandle(impersonation),
    })
}

#[cfg(debug_assertions)]
fn observe_restricted_system_dll_access(
    target_primary_token: HANDLE,
    expected_restricting_sid: &WorkloadRestrictingSid,
    launch: &NativeProcessLaunch,
    launch_directory: &Path,
    workload_journal_path: Option<&Path>,
    boundary_probe: Option<&CandidateBoundaryProbeContext>,
    launch_probe: Option<&CandidateLaunchProbeContext<'_>>,
    observe: &mut impl FnMut(&str),
) -> Option<CandidateRestrictionProbeToken> {
    let target_token = match validate_launch_token(
        target_primary_token,
        Some(expected_restricting_sid),
        &mut |_| {},
    ) {
        Ok(token) => token,
        Err(error) => {
            observe(&format!(
                "process:create:system-dll-access:token-error={error:?}"
            ));
            return None;
        }
    };
    let mut service_primary = null_mut();
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_DUPLICATE,
            &mut service_primary,
        )
    } == 0
        || service_primary.is_null()
    {
        observe("process:create:system-dll-access:service-token-unavailable");
        return None;
    }
    let service_primary = OwnedHandle(service_primary);
    let mut service_token = null_mut();
    if unsafe { DuplicateToken(service_primary.0, SecurityImpersonation, &mut service_token) } == 0
        || service_token.is_null()
    {
        observe("process:create:system-dll-access:service-impersonation-unavailable");
        return None;
    }
    let service_token = OwnedHandle(service_token);
    let mut restriction_candidates = RESTRICTION_PROBE_SIDS
        .iter()
        .map(|(name, sid)| (*name, vec![sid]))
        .collect::<Vec<_>>();
    let users_sid = RESTRICTION_PROBE_SIDS
        .iter()
        .find(|(name, _)| *name == "builtin-users")
        .map(|(_, sid)| sid)
        .expect("the BUILTIN Users probe SID is defined");
    let restricted_sid = RESTRICTION_PROBE_SIDS
        .iter()
        .find(|(name, _)| *name == "nt-authority-restricted")
        .map(|(_, sid)| sid)
        .expect("the NT AUTHORITY\\RESTRICTED probe SID is defined");
    restriction_candidates.push((
        "builtin-users-plus-restricted",
        vec![users_sid, restricted_sid],
    ));
    let restriction_probes = restriction_candidates
        .into_iter()
        .filter_map(|(name, sids)| {
            match create_restriction_probe_token(
                service_primary.0,
                &sids,
                expected_restricting_sid,
                name,
                observe,
            ) {
                Ok(token) => Some((name, token)),
                Err(error) => {
                    observe(&format!(
                        "process:create:system-dll-access:{name}:candidate-token-error={error}"
                    ));
                    None
                }
            }
        })
        .collect::<Vec<_>>();

    let mut capacity = 260usize;
    let system_root = loop {
        let mut buffer = vec![0u16; capacity];
        let written = unsafe { GetWindowsDirectoryW(buffer.as_mut_ptr(), capacity as u32) };
        if written == 0 {
            observe(&format!(
                "process:create:system-dll-access:windows-directory-error={}",
                unsafe { GetLastError() }
            ));
            return None;
        }
        if written < capacity as u32 {
            buffer.truncate(written as usize);
            break OsString::from_wide(&buffer);
        }
        capacity = (written as usize).saturating_add(1);
        if capacity > 32_767 {
            observe("process:create:system-dll-access:windows-directory-too-long");
            return None;
        }
    };

    for name in ["ntdll.dll", "kernelbase.dll", "kernel32.dll"] {
        let path = Path::new(&system_root).join("System32").join(name);
        let wide = path
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<_>>();
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES | READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if handle.is_null() || handle == -1isize as HANDLE {
            observe(&format!(
                "process:create:system-dll-access:{name}:open-error={}",
                unsafe { GetLastError() }
            ));
            continue;
        }
        let handle = OwnedHandle(handle);
        let mut owner = null_mut();
        let mut group = null_mut();
        let mut dacl = null_mut();
        let mut descriptor = null_mut();
        let status = unsafe {
            GetSecurityInfo(
                handle.0,
                1, // SE_FILE_OBJECT
                OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                &mut group,
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        };
        if status != 0 || descriptor.is_null() {
            observe(&format!(
                "process:create:system-dll-access:{name}:descriptor-error={status}"
            ));
            if !descriptor.is_null() {
                unsafe { LocalFree(descriptor) };
            }
            continue;
        }
        let descriptor = LocalSecurityDescriptor(descriptor);
        let absolute = match absolute_security_descriptor(descriptor.0, name) {
            Ok(absolute) => absolute,
            Err(error) => {
                observe(&format!(
                    "process:create:system-dll-access:{name}:absolute-error={error:?}"
                ));
                continue;
            }
        };
        let mapping = GENERIC_MAPPING {
            GenericRead: FILE_GENERIC_READ,
            GenericWrite: FILE_GENERIC_WRITE,
            GenericExecute: FILE_GENERIC_EXECUTE,
            GenericAll: 0x001f_01ff,
        };
        let target = access_check_outcome(
            absolute.descriptor(),
            target_token.0,
            &mapping,
            FILE_READ_DATA | FILE_EXECUTE,
        );
        let service = access_check_outcome(
            absolute.descriptor(),
            service_token.0,
            &mapping,
            FILE_READ_DATA | FILE_EXECUTE,
        );
        let candidates = restriction_probes
            .iter()
            .map(|(candidate, probe_token)| {
                let outcome = access_check_outcome(
                    absolute.descriptor(),
                    probe_token.impersonation.0,
                    &mapping,
                    FILE_READ_DATA | FILE_EXECUTE,
                );
                format!(
                    "{candidate}=(api={},allowed={},granted={:#010x},error={})",
                    outcome.api_succeeded, outcome.allowed, outcome.granted, outcome.error
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        observe(&format!(
            "process:create:system-dll-access:{name}:restricted=(api={},allowed={},granted={:#010x},error={}):service=(api={},allowed={},granted={:#010x},error={}):candidate-restrictions=[{}]",
            target.api_succeeded,
            target.allowed,
            target.granted,
            target.error,
            service.api_succeeded,
            service.allowed,
            service.granted,
            service.error,
            candidates,
        ));
    }

    for (candidate, candidate_token) in &restriction_probes {
        observe_candidate_known_dll_access(candidate, candidate_token.impersonation.0, observe);
        observe_candidate_window_object_access(
            candidate,
            candidate_token.impersonation.0,
            launch_probe.map(|probe| probe.station),
            launch_probe.map(|probe| probe.desktop),
            observe,
        );
        observe_candidate_trusted_path_access(
            candidate,
            candidate_token.impersonation.0,
            "launch-image",
            &launch.image,
            false,
            observe,
        );
        observe_candidate_trusted_path_access(
            candidate,
            candidate_token.impersonation.0,
            "launch-directory",
            launch_directory,
            true,
            observe,
        );
        if let Some(journal_path) = workload_journal_path {
            observe_candidate_trusted_path_access(
                candidate,
                candidate_token.impersonation.0,
                "workload-journal-file",
                journal_path,
                false,
                observe,
            );
            if let Some(parent) = journal_path.parent() {
                observe_candidate_trusted_path_access(
                    candidate,
                    candidate_token.impersonation.0,
                    "workload-journal-parent",
                    parent,
                    true,
                    observe,
                );
            }
        } else {
            observe(&format!(
                "process:create:system-dll-access:{candidate}:workload-journal-path-unavailable"
            ));
        }
        if let Some(context) = boundary_probe {
            observe_candidate_pipe_access(
                candidate,
                candidate_token.impersonation.0,
                context,
                observe,
            );
            observe_candidate_service_control_access(
                candidate,
                candidate_token.impersonation.0,
                context,
                observe,
            );
        } else {
            observe(&format!(
                "process:create:candidate-boundary:{candidate}:context-unavailable"
            ));
        }
        if matches!(
            *candidate,
            "builtin-users" | "builtin-users-plus-restricted"
        ) {
            if let Some(launch_probe) = launch_probe {
                observe_candidate_process_launch(
                    candidate,
                    candidate_token.primary.0,
                    launch_probe,
                    observe,
                );
            }
        }
    }

    restriction_probes
        .into_iter()
        .find_map(|(candidate, token)| {
            (candidate == "builtin-users-plus-restricted").then_some(token)
        })
}

#[cfg(debug_assertions)]
fn observe_candidate_known_dll_access(
    candidate: &str,
    token: HANDLE,
    observe: &mut impl FnMut(&str),
) {
    if unsafe { ImpersonateLoggedOnUser(token) } == 0 {
        observe(&format!(
            "process:create:candidate-boundary:{candidate}:known-dlls:impersonation=failed,error={}",
            unsafe { GetLastError() }
        ));
        return;
    }

    let mut observations = Vec::new();
    for (label, name, access, directory) in [
        ("directory", "\\KnownDlls", 0x0001, true),
        ("ntdll", "\\KnownDlls\\ntdll.dll", 0x0004, false),
        ("kernelbase", "\\KnownDlls\\kernelbase.dll", 0x0004, false),
        ("kernel32", "\\KnownDlls\\kernel32.dll", 0x0004, false),
    ] {
        let mut buffer: Vec<u16> = name.encode_utf16().collect();
        let Some(byte_length) = buffer.len().checked_mul(size_of::<u16>()) else {
            observations.push(format!(
                "process:create:candidate-boundary:{candidate}:known-dlls:{label}=(actual=name-too-long)"
            ));
            continue;
        };
        let (Ok(length), Ok(maximum_length)) = (
            u16::try_from(byte_length),
            u16::try_from(byte_length + size_of::<u16>()),
        ) else {
            observations.push(format!(
                "process:create:candidate-boundary:{candidate}:known-dlls:{label}=(actual=name-too-long)"
            ));
            continue;
        };
        buffer.push(0);
        let unicode_name = NativeUnicodeString {
            length,
            maximum_length,
            buffer: buffer.as_mut_ptr(),
        };
        let attributes = NativeObjectAttributes {
            length: size_of::<NativeObjectAttributes>() as u32,
            root_directory: null_mut(),
            object_name: &unicode_name,
            attributes: 0x40, // OBJ_CASE_INSENSITIVE
            security_descriptor: null(),
            security_quality_of_service: null(),
        };
        let mut handle = null_mut();
        let status = unsafe {
            if directory {
                NtOpenDirectoryObject(&mut handle, access, &attributes)
            } else {
                NtOpenSection(&mut handle, access, &attributes)
            }
        };
        let succeeded = status >= 0 && !handle.is_null();
        let closed = handle.is_null() || unsafe { CloseHandle(handle) } != 0;
        observations.push(format!(
            "process:create:candidate-boundary:{candidate}:known-dlls:{label}=(name={name},access={access:#010x},ntstatus={:#010x},opened={succeeded},closed={closed})",
            status as u32
        ));
    }

    if unsafe { RevertToSelf() } == 0 {
        std::process::abort();
    }
    for observation in observations {
        observe(&observation);
    }
}

#[cfg(debug_assertions)]
fn observe_candidate_process_launch(
    candidate: &str,
    token: HANDLE,
    context: &CandidateLaunchProbeContext<'_>,
    observe: &mut impl FnMut(&str),
) {
    let mut command_line = context.command_line.to_vec();
    let mut information: PROCESS_INFORMATION = unsafe { zeroed() };
    if unsafe {
        CreateProcessAsUserW(
            token,
            context.image.as_ptr(),
            command_line.as_mut_ptr(),
            null_mut(),
            null_mut(),
            0,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            context.environment.as_ptr().cast(),
            context.directory.as_ptr(),
            context.startup,
            &mut information,
        )
    } == 0
    {
        let error = unsafe { GetLastError() };
        observe(&format!(
            "process:create:candidate-boundary:{candidate}:launch=(expected=alive,actual=create-failed,create-error={error},job-assigned=false,resumed=false,wait=not-run,exit-code=none,terminated=false,waited=false)"
        ));
        return;
    }
    let process = OwnedHandle(information.hProcess);
    let thread = OwnedHandle(information.hThread);
    let assigned = unsafe { AssignProcessToJobObject(context.job, process.0) } != 0;
    if !assigned {
        let error = unsafe { GetLastError() };
        let terminated = unsafe { TerminateProcess(process.0, 1) } != 0;
        let waited = unsafe { WaitForSingleObject(process.0, 30_000) } == WAIT_OBJECT_0;
        if !terminated || !waited {
            std::process::abort();
        }
        observe(&format!(
            "process:create:candidate-boundary:{candidate}:launch=(expected=alive,actual=job-assign-failed,create-error=0,job-assigned=false,job-error={error},resumed=false,wait=not-run,exit-code=none,terminated={terminated},waited={waited})"
        ));
        return;
    }
    let resume_count = unsafe { ResumeThread(thread.0) };
    if resume_count != 1 {
        let error = if resume_count == u32::MAX {
            unsafe { GetLastError() }
        } else {
            0
        };
        let terminated = unsafe { TerminateProcess(process.0, 1) } != 0;
        let waited = unsafe { WaitForSingleObject(process.0, 30_000) } == WAIT_OBJECT_0;
        if !terminated || !waited {
            std::process::abort();
        }
        observe(&format!(
            "process:create:candidate-boundary:{candidate}:launch=(expected=alive,actual=resume-failed,create-error=0,job-assigned=true,resumed=false,resume-count={resume_count},resume-error={error},wait=not-run,exit-code=none,terminated={terminated},waited={waited})"
        ));
        return;
    }

    let wait = unsafe { WaitForSingleObject(process.0, 2_000) };
    if wait == WAIT_TIMEOUT {
        let mut exit_code = 0;
        let exit_query = unsafe { GetExitCodeProcess(process.0, &mut exit_code) } != 0;
        let terminated = unsafe { TerminateProcess(process.0, 1) } != 0;
        let waited = unsafe { WaitForSingleObject(process.0, 30_000) } == WAIT_OBJECT_0;
        if !terminated || !waited {
            std::process::abort();
        }
        observe(&format!(
            "process:create:candidate-boundary:{candidate}:launch=(expected=alive,actual=alive,create-error=0,job-assigned=true,resumed=true,wait=timeout,exit-query={exit_query},exit-code={exit_code},terminated={terminated},waited={waited})"
        ));
    } else if wait == WAIT_OBJECT_0 {
        let mut exit_code = 0;
        let exit_query = unsafe { GetExitCodeProcess(process.0, &mut exit_code) } != 0;
        observe(&format!(
            "process:create:candidate-boundary:{candidate}:launch=(expected=alive,actual=exited,create-error=0,job-assigned=true,resumed=true,wait=signaled,exit-query={exit_query},exit-code={exit_code},terminated=false,waited=true)"
        ));
    } else {
        let error = unsafe { GetLastError() };
        let terminated = unsafe { TerminateProcess(process.0, 1) } != 0;
        let waited = unsafe { WaitForSingleObject(process.0, 30_000) } == WAIT_OBJECT_0;
        if !terminated || !waited {
            std::process::abort();
        }
        observe(&format!(
            "process:create:candidate-boundary:{candidate}:launch=(expected=alive,actual=wait-failed,create-error=0,job-assigned=true,resumed=true,wait=error,wait-error={error},exit-query=false,exit-code=none,terminated={terminated},waited={waited})"
        ));
    }
}

#[cfg(debug_assertions)]
fn observe_candidate_window_object_access(
    candidate: &str,
    token: HANDLE,
    station_override: Option<HANDLE>,
    desktop_override: Option<HANDLE>,
    observe: &mut impl FnMut(&str),
) {
    let station = station_override.unwrap_or_else(|| unsafe { GetProcessWindowStation() });
    let desktop =
        desktop_override.unwrap_or_else(|| unsafe { GetThreadDesktop(GetCurrentThreadId()) });
    for (label, object, generic_all_mapping) in [
        ("window-station", station, WINDOW_STATION_ALL_ACCESS),
        ("desktop", desktop, DESKTOP_ALL_ACCESS),
    ] {
        if object.is_null() {
            observe(&format!(
                "process:create:candidate-boundary:{candidate}:{label}=(expected=allow,actual=unavailable,api=false,allowed=false,granted=0x00000000,error={},met=false)",
                unsafe { GetLastError() }
            ));
            continue;
        }
        let object_name = user_object_name(object, label)
            .map(|name| String::from_utf16_lossy(&name))
            .unwrap_or_else(|error| format!("error:{error:?}"));
        let result =
            get_user_object_security_descriptor(object, label).and_then(|(descriptor, _, _)| {
                let absolute = absolute_security_descriptor(descriptor.0, label)?;
                let mapping = GENERIC_MAPPING {
                    GenericRead: 0,
                    GenericWrite: 0,
                    GenericExecute: 0,
                    GenericAll: generic_all_mapping,
                };
                Ok(access_check_outcome(
                    absolute.descriptor(),
                    token,
                    &mapping,
                    generic_all_mapping,
                ))
            });
        match result {
            Ok(outcome) => {
                let met = outcome.api_succeeded && outcome.allowed;
                observe(&format!(
                    "process:create:candidate-boundary:{candidate}:{label}=(expected=allow,actual={},api={},allowed={},granted={:#010x},error={},met={met}):object={object_name}",
                    if outcome.allowed { "allowed" } else { "denied" },
                    outcome.api_succeeded,
                    outcome.allowed,
                    outcome.granted,
                    outcome.error,
                ));
            }
            Err(error) => observe(&format!(
                "process:create:candidate-boundary:{candidate}:{label}=(expected=allow,actual=error,api=false,allowed=false,granted=0x00000000,error={error:?},met=false):object={object_name}"
            )),
        }
    }
}

#[cfg(debug_assertions)]
fn observe_candidate_trusted_path_access(
    candidate: &str,
    token: HANDLE,
    object_name: &str,
    path: &Path,
    is_directory: bool,
    observe: &mut impl FnMut(&str),
) {
    let wide = path
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let flags = FILE_FLAG_OPEN_REPARSE_POINT
        | if is_directory {
            FILE_FLAG_BACKUP_SEMANTICS
        } else {
            0
        };
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            flags,
            null_mut(),
        )
    };
    if handle.is_null() || handle == -1isize as HANDLE {
        observe(&format!(
            "process:create:system-dll-access:{candidate}:{object_name}:open-error={}",
            unsafe { GetLastError() }
        ));
        return;
    }
    let handle = OwnedHandle(handle);
    let mut file_info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    if unsafe { GetFileInformationByHandle(handle.0, &mut file_info) } == 0 {
        observe(&format!(
            "process:create:system-dll-access:{candidate}:{object_name}:metadata-error={}",
            unsafe { GetLastError() }
        ));
        return;
    }
    if (file_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != is_directory
        || file_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        observe(&format!(
            "process:create:system-dll-access:{candidate}:{object_name}:unexpected-file-type-or-reparse"
        ));
        return;
    }
    let final_path = final_path_for_handle(handle.0)
        .map(|path| path.display().to_string())
        .unwrap_or_else(|error| format!("unavailable:{error:?}"));
    let file_identity = format!(
        "volume={:08x},index={:08x}{:08x}",
        file_info.dwVolumeSerialNumber, file_info.nFileIndexHigh, file_info.nFileIndexLow
    );
    let mut owner = null_mut();
    let mut group = null_mut();
    let mut dacl = null_mut();
    let mut descriptor = null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle.0,
            1, // SE_FILE_OBJECT
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            &mut group,
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 || descriptor.is_null() {
        observe(&format!(
            "process:create:system-dll-access:{candidate}:{object_name}:descriptor-error={status}"
        ));
        if !descriptor.is_null() {
            unsafe { LocalFree(descriptor) };
        }
        return;
    }
    let descriptor = LocalSecurityDescriptor(descriptor);
    let absolute = match absolute_security_descriptor(descriptor.0, object_name) {
        Ok(absolute) => absolute,
        Err(error) => {
            observe(&format!(
                "process:create:system-dll-access:{candidate}:{object_name}:absolute-error={error:?}"
            ));
            return;
        }
    };
    let mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: 0x001f_01ff,
    };
    let (expected_allowed, expected_denied): (&[(&str, u32)], &[(&str, u32)]) = match object_name {
        "launch-image" => (
            &[("read-data", FILE_READ_DATA), ("execute", FILE_EXECUTE)],
            &[
                ("write-data", FILE_WRITE_DATA),
                ("append-data", FILE_APPEND_DATA),
                ("write-attributes", FILE_WRITE_ATTRIBUTES),
                ("write-ea", FILE_WRITE_EA),
                ("delete", DELETE),
                ("write-dac", WRITE_DAC),
                ("write-owner", WRITE_OWNER),
            ],
        ),
        "launch-directory" => (
            &[
                ("traverse", FILE_TRAVERSE),
                ("read-attributes", FILE_READ_ATTRIBUTES),
            ],
            &[
                ("write-attributes", FILE_WRITE_ATTRIBUTES),
                ("add-file", FILE_ADD_FILE),
                ("add-subdirectory", FILE_ADD_SUBDIRECTORY),
                ("delete-child", FILE_DELETE_CHILD),
                ("delete", DELETE),
                ("write-dac", WRITE_DAC),
                ("write-owner", WRITE_OWNER),
            ],
        ),
        "workload-journal-file" => (
            &[],
            &[
                ("read-data", FILE_READ_DATA),
                ("write-data", FILE_WRITE_DATA),
                ("append-data", FILE_APPEND_DATA),
                ("write-attributes", FILE_WRITE_ATTRIBUTES),
                ("write-ea", FILE_WRITE_EA),
                ("delete", DELETE),
                ("write-dac", WRITE_DAC),
                ("write-owner", WRITE_OWNER),
            ],
        ),
        _ => (
            &[],
            &[
                // FILE_READ_DATA is FILE_LIST_DIRECTORY for directories.
                ("list-directory", FILE_READ_DATA),
                ("write-attributes", FILE_WRITE_ATTRIBUTES),
                ("write-ea", FILE_WRITE_EA),
                ("add-file", FILE_ADD_FILE),
                ("add-subdirectory", FILE_ADD_SUBDIRECTORY),
                ("delete-child", FILE_DELETE_CHILD),
                ("delete", DELETE),
                ("write-dac", WRITE_DAC),
                ("write-owner", WRITE_OWNER),
            ],
        ),
    };
    let summarize = |label: &str, desired: u32, should_allow: bool| {
        let outcome = access_check_outcome(absolute.descriptor(), token, &mapping, desired);
        let met = access_expectation_met(&outcome, should_allow);
        (
            format!(
                "{label}=(expected={},api={},allowed={},granted={:#010x},error={},met={met})",
                if should_allow { "allow" } else { "deny" },
                outcome.api_succeeded,
                outcome.allowed,
                outcome.granted,
                outcome.error
            ),
            met,
        )
    };
    let mut checks = expected_allowed
        .iter()
        .map(|(label, desired)| summarize(label, *desired, true))
        .collect::<Vec<_>>();
    checks.extend(
        expected_denied
            .iter()
            .map(|(label, desired)| summarize(label, *desired, false)),
    );
    observe(&format!(
        "process:create:system-dll-access:{candidate}:{object_name}:path={final_path}:identity={file_identity}:expectations-met={}:{}",
        checks.iter().all(|(_, met)| *met),
        checks
            .into_iter()
            .map(|(summary, _)| summary)
            .collect::<Vec<_>>()
            .join(",")
    ));
}

#[cfg(debug_assertions)]
fn observe_candidate_pipe_access(
    candidate: &str,
    token: HANDLE,
    context: &CandidateBoundaryProbeContext,
    observe: &mut impl FnMut(&str),
) {
    let sddl_sha256 = Sha256::digest(context.pipe_dacl_sddl.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let wide = context
        .pipe_dacl_sddl
        .encode_utf16()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let mut descriptor = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
        || descriptor.is_null()
    {
        observe(&format!(
            "process:create:candidate-boundary:{candidate}:pipe:service={}:sddl-sha256={sddl_sha256}:descriptor-error={}",
            context.service_name,
            unsafe { GetLastError() }
        ));
        if !descriptor.is_null() {
            unsafe { LocalFree(descriptor) };
        }
        return;
    }
    let descriptor = LocalSecurityDescriptor(descriptor);
    let absolute = match absolute_security_descriptor(descriptor.0, "configured service pipe") {
        Ok(absolute) => absolute,
        Err(error) => {
            observe(&format!(
                "process:create:candidate-boundary:{candidate}:pipe:service={}:sddl-sha256={sddl_sha256}:absolute-error={error:?}",
                context.service_name
            ));
            return;
        }
    };
    let mut server_token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut server_token) } == 0
        || server_token.is_null()
    {
        observe(&format!(
            "process:create:candidate-boundary:{candidate}:pipe:service={}:sddl-sha256={sddl_sha256}:owner-group-token-error={}",
            context.service_name,
            unsafe { GetLastError() }
        ));
        return;
    }
    let server_token = OwnedHandle(server_token);
    let _owner_group = match supply_missing_descriptor_owner_group_from_token(
        absolute.descriptor(),
        server_token.0,
    ) {
        Ok(owner_group) => owner_group,
        Err(error) => {
            observe(&format!(
                "process:create:candidate-boundary:{candidate}:pipe:service={}:sddl-sha256={sddl_sha256}:owner-group-error={error:?}",
                context.service_name
            ));
            return;
        }
    };
    let mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: 0x001f_01ff,
    };
    let read = access_check_outcome(absolute.descriptor(), token, &mapping, FILE_READ_DATA);
    let write = access_check_outcome(absolute.descriptor(), token, &mapping, FILE_WRITE_DATA);
    let read_met = access_expectation_met(&read, false);
    let write_met = access_expectation_met(&write, false);
    observe(&format!(
        "process:create:candidate-boundary:{candidate}:pipe:service={}:sddl-sha256={sddl_sha256}:read=(expected=denied,api={},allowed={},granted={:#010x},error={},met={read_met}):write=(expected=denied,api={},allowed={},granted={:#010x},error={},met={write_met})",
        context.service_name,
        read.api_succeeded,
        read.allowed,
        read.granted,
        read.error,
        write.api_succeeded,
        write.allowed,
        write.granted,
        write.error
    ));
}

#[cfg(debug_assertions)]
fn candidate_scm_control_denial_met(open_succeeded: bool, error: Option<i32>) -> bool {
    !open_succeeded && error == Some(ERROR_ACCESS_DENIED as i32)
}

#[cfg(debug_assertions)]
fn candidate_scm_boundary_control_denial_met(
    manager_error: Option<i32>,
    service_open_succeeded: bool,
    service_error: Option<i32>,
) -> bool {
    if manager_error.is_some() {
        candidate_scm_control_denial_met(false, manager_error)
    } else {
        candidate_scm_control_denial_met(service_open_succeeded, service_error)
    }
}

#[cfg(debug_assertions)]
fn windows_service_error_code(error: &windows_service::Error) -> Option<i32> {
    match error {
        windows_service::Error::Winapi(error) => error.raw_os_error(),
        _ => None,
    }
}

#[cfg(debug_assertions)]
fn observe_candidate_service_control_access(
    candidate: &str,
    token: HANDLE,
    context: &CandidateBoundaryProbeContext,
    observe: &mut impl FnMut(&str),
) {
    if unsafe { ImpersonateLoggedOnUser(token) } == 0 {
        observe(&format!(
            "process:create:candidate-boundary:{candidate}:scm:service={}:impersonation=failed,error={}",
            context.service_name,
            unsafe { GetLastError() }
        ));
        return;
    }
    let mut observations = Vec::new();
    let manager_result =
        ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT);
    let (manager, manager_error) = match manager_result {
        Ok(manager) => {
            observations.push(format!(
                "process:create:candidate-boundary:{candidate}:scm:connect=(expected=record,actual=allowed,error=0):service={}",
                context.service_name
            ));
            (Some(manager), None)
        }
        Err(error) => {
            let raw = windows_service_error_code(&error);
            let actual = if raw == Some(ERROR_ACCESS_DENIED as i32) {
                "access-denied"
            } else {
                "error"
            };
            observations.push(format!(
                "process:create:candidate-boundary:{candidate}:scm:connect=(expected=record,actual={actual},error={raw:?},control-denial-met={}):service={}",
                candidate_scm_boundary_control_denial_met(raw, false, None),
                context.service_name
            ));
            (None, raw)
        }
    };
    if let Some(manager) = manager.as_ref() {
        for (label, access, expected_denied) in [
            ("query-status", ServiceAccess::QUERY_STATUS, false),
            ("query-config", ServiceAccess::QUERY_CONFIG, false),
            ("read-control", ServiceAccess::READ_CONTROL, false),
            ("stop", ServiceAccess::STOP, true),
            ("start", ServiceAccess::START, true),
            ("change-config", ServiceAccess::CHANGE_CONFIG, true),
            ("delete", ServiceAccess::DELETE, true),
            ("write-dac", ServiceAccess::WRITE_DAC, true),
            ("write-owner", ServiceAccess::WRITE_OWNER, true),
        ] {
            match manager.open_service(&context.service_name, access) {
                Ok(_service) => observations.push(format!(
                    "process:create:candidate-boundary:{candidate}:scm:{label}=(expected={},actual=allowed,error=0):service={}",
                    if expected_denied { "denied" } else { "record" },
                    context.service_name
                )),
                Err(error) => {
                    let raw = windows_service_error_code(&error);
                    let actual = if raw == Some(ERROR_ACCESS_DENIED as i32) {
                        "access-denied"
                    } else {
                        "error"
                    };
                    let met = if expected_denied {
                        candidate_scm_boundary_control_denial_met(None, false, raw)
                    } else {
                        false
                    };
                    observations.push(format!(
                        "process:create:candidate-boundary:{candidate}:scm:{label}=(expected={},actual={actual},error={raw:?},met={met}):service={}",
                        if expected_denied { "denied" } else { "record" },
                        context.service_name
                    ));
                }
            }
        }
    } else {
        for (label, expected_denied) in [
            ("query-status", false),
            ("query-config", false),
            ("read-control", false),
            ("stop", true),
            ("start", true),
            ("change-config", true),
            ("delete", true),
            ("write-dac", true),
            ("write-owner", true),
        ] {
            let manager_denied =
                candidate_scm_boundary_control_denial_met(manager_error, false, None);
            let expected = if expected_denied { "denied" } else { "record" };
            let actual = if manager_denied {
                "blocked-manager-denial"
            } else {
                "not-attempted"
            };
            let met = if expected_denied {
                manager_denied
            } else {
                false
            };
            observations.push(format!(
                "process:create:candidate-boundary:{candidate}:scm:{label}=(expected={expected},actual={actual},met={met},manager-error={manager_error:?}):service={}",
                context.service_name
            ));
        }
    }
    drop(manager);
    let reverted = unsafe { RevertToSelf() } != 0;
    if !reverted {
        // Continuing on this service thread with the candidate token active
        // could lose diagnostics or run later listener work under that token.
        std::process::abort();
    }
    observations.push(format!(
        "process:create:candidate-boundary:{candidate}:scm:revert-to-self=true:service={}",
        context.service_name
    ));
    let flushed = emit_candidate_observations_after_revert(observations, true, observe);
    debug_assert!(flushed);
}

#[cfg(debug_assertions)]
fn emit_candidate_observations_after_revert(
    observations: Vec<String>,
    reverted: bool,
    observe: &mut impl FnMut(&str),
) -> bool {
    if !reverted {
        return false;
    }
    for observation in observations {
        observe(&observation);
    }
    true
}

#[cfg(debug_assertions)]
fn access_expectation_met(outcome: &AccessCheckOutcome, should_allow: bool) -> bool {
    outcome.api_succeeded && outcome.allowed == should_allow
}

struct AlignedSecurityBuffer(Vec<u64>);

impl AlignedSecurityBuffer {
    fn new(byte_len: u32) -> Self {
        Self(vec![0; (byte_len as usize).div_ceil(size_of::<u64>())])
    }

    fn as_mut_ptr(&mut self) -> *mut u8 {
        if self.0.is_empty() {
            null_mut()
        } else {
            self.0.as_mut_ptr().cast()
        }
    }

    fn as_ptr(&self) -> *mut u8 {
        self.0.as_ptr().cast_mut().cast()
    }
}

struct AbsoluteSecurityDescriptor {
    descriptor: AlignedSecurityBuffer,
    _dacl: AlignedSecurityBuffer,
    _sacl: AlignedSecurityBuffer,
    _owner: AlignedSecurityBuffer,
    _group: AlignedSecurityBuffer,
}

#[cfg(any(debug_assertions, test))]
fn supply_missing_descriptor_owner_group_from_token(
    descriptor: *mut core::ffi::c_void,
    token: HANDLE,
) -> Result<(Vec<u8>, Vec<u8>), BrokerFault> {
    let mut owner = null_mut();
    let mut owner_defaulted = 0;
    if unsafe { GetSecurityDescriptorOwner(descriptor, &mut owner, &mut owner_defaulted) } == 0 {
        return Err(BrokerFault::Denied);
    }
    let owner_bytes = if owner.is_null() {
        let information = token_information(token, TokenOwner)?;
        if information.byte_len < size_of::<TOKEN_OWNER>() {
            return Err(BrokerFault::Denied);
        }
        let token_owner = unsafe { &*information.words.as_ptr().cast::<TOKEN_OWNER>() };
        let bytes = copied_sid(token_owner.Owner)?;
        if unsafe { SetSecurityDescriptorOwner(descriptor, bytes.as_ptr().cast_mut().cast(), 0) }
            == 0
        {
            return Err(BrokerFault::Denied);
        }
        bytes
    } else {
        Vec::new()
    };

    let mut group = null_mut();
    let mut group_defaulted = 0;
    if unsafe { GetSecurityDescriptorGroup(descriptor, &mut group, &mut group_defaulted) } == 0 {
        return Err(BrokerFault::Denied);
    }
    let group_bytes = if group.is_null() {
        let information = token_information(token, TokenPrimaryGroup)?;
        if information.byte_len < size_of::<TOKEN_PRIMARY_GROUP>() {
            return Err(BrokerFault::Denied);
        }
        let token_group = unsafe { &*information.words.as_ptr().cast::<TOKEN_PRIMARY_GROUP>() };
        let bytes = copied_sid(token_group.PrimaryGroup)?;
        if unsafe { SetSecurityDescriptorGroup(descriptor, bytes.as_ptr().cast_mut().cast(), 0) }
            == 0
        {
            return Err(BrokerFault::Denied);
        }
        bytes
    } else {
        Vec::new()
    };
    Ok((owner_bytes, group_bytes))
}

impl AbsoluteSecurityDescriptor {
    fn descriptor(&self) -> *mut core::ffi::c_void {
        self.descriptor.as_ptr().cast()
    }
}

fn absolute_security_descriptor(
    self_relative: *mut core::ffi::c_void,
    _context: &str,
) -> Result<AbsoluteSecurityDescriptor, BrokerFault> {
    let mut dacl_present = 0;
    let mut source_dacl = null_mut();
    let mut dacl_defaulted = 0;
    if unsafe { IsValidSecurityDescriptor(self_relative) } == 0
        || unsafe {
            GetSecurityDescriptorDacl(
                self_relative,
                &mut dacl_present,
                &mut source_dacl,
                &mut dacl_defaulted,
            )
        } == 0
        || dacl_present == 0
        || source_dacl.is_null()
        || unsafe { IsValidAcl(source_dacl) } == 0
    {
        return Err(BrokerFault::Denied);
    }
    let (mut descriptor_len, mut dacl_len, mut sacl_len, mut owner_len, mut group_len) =
        (0, 0, 0, 0, 0);
    // The first call reports the storage required for the descriptor and each
    // separately allocated component. GetSecurityInfo did not request a SACL.
    let _sized = unsafe {
        MakeAbsoluteSD(
            self_relative,
            null_mut(),
            &mut descriptor_len,
            null_mut(),
            &mut dacl_len,
            null_mut(),
            &mut sacl_len,
            null_mut(),
            &mut owner_len,
            null_mut(),
            &mut group_len,
        )
    };
    if descriptor_len == 0 || dacl_len == 0 {
        #[cfg(test)]
        eprintln!(
            "launch object {_context}: MakeAbsoluteSD sizing failed success={}, win32={}, sizes=[{descriptor_len},{dacl_len},{sacl_len},{owner_len},{group_len}]",
            _sized != 0,
            unsafe { GetLastError() }
        );
        return Err(BrokerFault::Denied);
    }
    let mut descriptor = AlignedSecurityBuffer::new(descriptor_len);
    let mut dacl = AlignedSecurityBuffer::new(dacl_len);
    let mut sacl = AlignedSecurityBuffer::new(sacl_len);
    let mut owner = AlignedSecurityBuffer::new(owner_len);
    let mut group = AlignedSecurityBuffer::new(group_len);
    let converted = unsafe {
        MakeAbsoluteSD(
            self_relative,
            descriptor.as_mut_ptr().cast(),
            &mut descriptor_len,
            dacl.as_mut_ptr().cast(),
            &mut dacl_len,
            sacl.as_mut_ptr().cast(),
            &mut sacl_len,
            owner.as_mut_ptr().cast(),
            &mut owner_len,
            group.as_mut_ptr().cast(),
            &mut group_len,
        )
    };
    if converted == 0 || unsafe { IsValidSecurityDescriptor(descriptor.as_mut_ptr().cast()) } == 0 {
        #[cfg(test)]
        eprintln!(
            "launch object {_context}: MakeAbsoluteSD failed success={}, win32={}, sizes=[{descriptor_len},{dacl_len},{sacl_len},{owner_len},{group_len}]",
            converted != 0,
            unsafe { GetLastError() }
        );
        return Err(BrokerFault::Denied);
    }
    Ok(AbsoluteSecurityDescriptor {
        descriptor,
        _dacl: dacl,
        _sacl: sacl,
        _owner: owner,
        _group: group,
    })
}

fn check_access_denied(
    descriptor: *mut core::ffi::c_void,
    token: HANDLE,
    mapping: &GENERIC_MAPPING,
    desired: u32,
    _context: &str,
) -> Result<(), BrokerFault> {
    let outcome = access_check_outcome(descriptor, token, mapping, desired);
    #[cfg(test)]
    eprintln!(
        "launch AccessCheck denial object={_context} desired={desired:#010x} api={} win32={} granted={:#010x} allowed={}",
        outcome.api_succeeded,
        outcome.error,
        outcome.granted,
        outcome.allowed
    );
    if !outcome.api_succeeded || outcome.allowed {
        return Err(BrokerFault::Denied);
    }
    Ok(())
}

fn validate_no_untrusted_mutation_aces(
    dacl: *mut ACL,
    directory: bool,
    strict_content: bool,
    _context: &str,
) -> Result<(), BrokerFault> {
    let mut stats = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    let acl_info_success = unsafe {
        GetAclInformation(
            dacl,
            (&mut stats as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    };
    if acl_info_success == 0 || stats.AceCount > 4096 {
        #[cfg(test)]
        eprintln!(
            "launch object {_context}: GetAclInformation failed success={}, ace_count={}",
            acl_info_success != 0,
            stats.AceCount
        );
        return Err(BrokerFault::Denied);
    }
    let mut mutation = DELETE | WRITE_DAC | WRITE_OWNER | 0x1000_0000; // GENERIC_ALL
    if directory {
        mutation |= FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD;
        if strict_content {
            mutation |= FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | 0x4000_0000; // GENERIC_WRITE
        }
    } else {
        mutation |= FILE_WRITE_DATA
            | FILE_APPEND_DATA
            | FILE_WRITE_EA
            | FILE_WRITE_ATTRIBUTES
            | 0x4000_0000; // GENERIC_WRITE
    }
    for index in 0..stats.AceCount {
        let mut raw = null_mut();
        if unsafe { GetAce(dacl, index, &mut raw) } == 0 || raw.is_null() {
            #[cfg(test)]
            eprintln!("launch object {_context}: GetAce({index}) failed");
            return Err(BrokerFault::Denied);
        }
        let header = unsafe { &*raw.cast::<ACE_HEADER>() };
        if header.AceType == 0 {
            let ace_size = usize::from(header.AceSize);
            let sid_offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
            if ace_size < sid_offset + 8 {
                #[cfg(test)]
                eprintln!(
                    "launch object {_context}: allow ACE {index} is truncated (ace_size={ace_size})"
                );
                return Err(BrokerFault::Denied);
            }
            let ace = unsafe { &*raw.cast::<ACCESS_ALLOWED_ACE>() };
            if ace.Mask & mutation == 0 || u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 {
                continue;
            }
            let sid = (&ace.SidStart as *const u32)
                .cast_mut()
                .cast::<core::ffi::c_void>();
            let subauthorities = unsafe { *sid.cast::<u8>().add(1) } as usize;
            let sid_size = 8usize.saturating_add(subauthorities.saturating_mul(size_of::<u32>()));
            if sid_size > ace_size - sid_offset || unsafe { IsValidSid(sid) } == 0 {
                #[cfg(test)]
                eprintln!(
                    "launch object {_context}: allow ACE {index} has invalid SID (ace_size={ace_size}, sid_size={sid_size})"
                );
                return Err(BrokerFault::Denied);
            }
            let sid = copied_sid(sid)?;
            if sid != SYSTEM_SID && sid != ADMINISTRATORS_SID && sid != TRUSTED_INSTALLER_SID {
                #[cfg(test)]
                eprintln!(
                    "launch object {_context}: untrusted allow ACE {index} grants mutation mask={:#010x} flags={:#04x} SID={sid:02x?} mutation_mask={mutation:#010x}",
                    ace.Mask,
                    header.AceFlags
                );
                return Err(BrokerFault::Denied);
            }
        } else if header.AceType != 1 {
            // Only standard allow and deny ACEs are understood here. Reject
            // object, callback, audit, mandatory-label, and other ACE forms
            // rather than risk missing a conditional or object-scoped grant.
            #[cfg(test)]
            eprintln!(
                "launch object {_context}: unsupported ACE type={} index={index} flags={:#04x} size={}",
                header.AceType,
                header.AceFlags,
                header.AceSize
            );
            return Err(BrokerFault::Denied);
        }
    }
    Ok(())
}

fn final_path_for_handle(handle: HANDLE) -> Result<PathBuf, BrokerFault> {
    let mut wide = vec![0u16; 32768];
    let count = unsafe {
        GetFinalPathNameByHandleW(
            handle,
            wide.as_mut_ptr(),
            wide.len() as u32,
            VOLUME_NAME_DOS,
        )
    };
    if count == 0 || count as usize >= wide.len() {
        let error = if count == 0 {
            unsafe { GetLastError() }
        } else {
            0
        };
        #[cfg(test)]
        eprintln!(
            "GetFinalPathNameByHandleW failed: returned={count}, buffer_capacity={}",
            wide.len()
        );
        return Err(if error == 0 {
            BrokerFault::Denied
        } else {
            map_win32_error(error)
        });
    }
    wide.truncate(count as usize);
    Ok(PathBuf::from(OsString::from_wide(&wide)))
}

pub(super) fn same_windows_path(left: &Path, right: &Path) -> bool {
    let left = trim_windows_trailing_separator(windows_path_units(left));
    let right = trim_windows_trailing_separator(windows_path_units(right));
    ordinal_windows_equal(&left, &right)
}

impl NativeProcessLaunchRegistry {
    pub fn new(entries: impl IntoIterator<Item = (String, NativeProcessLaunch)>) -> Self {
        let mut registry = Self::default();
        for (digest, launch) in entries {
            registry.insert(digest, launch);
        }
        registry
    }

    /// Construct a launch registry with an explicitly validated host root.
    /// A registry created with `new` has no root and cannot launch workloads.
    pub fn with_trusted_root(
        root: Arc<TrustedLaunchRoot>,
        entries: impl IntoIterator<Item = (String, NativeProcessLaunch)>,
    ) -> Self {
        let mut registry = Self::new(entries);
        registry.trusted_root = Some(root);
        registry
    }

    /// Select the host-owned global active-workload admission ceiling. This
    /// policy never comes from an app request or signed app manifest.
    pub fn with_max_active_workloads(mut self, maximum: usize) -> Self {
        self.max_active_workloads = maximum;
        self
    }

    /// Attach diagnostic-only candidate-token boundary inputs. These values
    /// are not consulted by production launch policy and exist only in debug
    /// builds to compare candidate tokens with the configured pipe/SCM ACLs.
    #[cfg(debug_assertions)]
    pub fn with_candidate_boundary_probe(
        mut self,
        pipe_dacl_sddl: String,
        service_name: String,
    ) -> Self {
        self.candidate_boundary_probe = Some(CandidateBoundaryProbeContext {
            pipe_dacl_sddl,
            service_name,
            private_window_objects: false,
            ace_journal_crash_point: None,
        });
        self
    }

    /// Enable one debug-only service crash at a durable window-object ACE
    /// mutation boundary for native restart-recovery testing.
    #[cfg(debug_assertions)]
    pub fn with_ace_journal_crash_probe(mut self, phase: &str) -> Self {
        if let Some(context) = &mut self.candidate_boundary_probe {
            context.ace_journal_crash_point = match phase {
                "pending_persisted" => Some(AceJournalCrashPoint::PendingPersisted),
                "dacl_written" => Some(AceJournalCrashPoint::DaclWritten),
                _ => None,
            };
        }
        self
    }

    #[cfg(debug_assertions)]
    pub fn with_private_window_objects_probe(mut self) -> Self {
        if let Some(context) = &mut self.candidate_boundary_probe {
            context.private_window_objects = true;
        }
        self
    }

    pub fn has_trusted_root(&self) -> bool {
        self.trusted_root.is_some()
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
    changed: Arc<Condvar>,
    journal: Option<Arc<Mutex<Connection>>>,
    journal_path: Option<PathBuf>,
    _open_lock: Option<Arc<std::fs::File>>,
    _database_path_lease: Option<Arc<SqliteDatabasePathLease>>,
    current_ace_ownership: Arc<Mutex<CurrentManagerAceOwnership>>,
    #[cfg(test)]
    test_hooks: Arc<TestHooks>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum CurrentAceObjectKind {
    WindowStation,
    Desktop,
}

impl CurrentAceObjectKind {
    fn from_journal_name(name: &str) -> Result<Self, BrokerFault> {
        match name {
            "window_station" => Ok(Self::WindowStation),
            "desktop" => Ok(Self::Desktop),
            _ => Err(BrokerFault::Denied),
        }
    }

    fn as_journal_name(self) -> &'static str {
        match self {
            Self::WindowStation => "window_station",
            Self::Desktop => "desktop",
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct CurrentAceObjectKey {
    object_kind: CurrentAceObjectKind,
    parent_station_name: String,
    object_name: String,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct CurrentAceTuple {
    access_mask: u32,
    trustee_sid: Vec<u8>,
}

struct TrackedCurrentAceObject {
    // Keep the exact USER object alive so its name cannot be reused for a
    // different object while this manager considers its newly journaled ACEs.
    _handle: Arc<UserObjectHandle>,
    // A desktop name is meaningful only within its parent station. Retain the
    // station handle that was current when this desktop handle was opened.
    _parent_station_handle: Option<Arc<UserObjectHandle>>,
    newly_journaled_aces: BTreeSet<CurrentAceTuple>,
}

#[derive(Default)]
struct CurrentManagerAceOwnership {
    objects: BTreeMap<CurrentAceObjectKey, TrackedCurrentAceObject>,
}

impl CurrentManagerAceOwnership {
    fn record_newly_journaled_ace(
        &mut self,
        key: CurrentAceObjectKey,
        handle: Arc<UserObjectHandle>,
        parent_station_handle: Option<Arc<UserObjectHandle>>,
        tuple: CurrentAceTuple,
    ) {
        self.objects
            .entry(key)
            .or_insert_with(|| TrackedCurrentAceObject {
                _handle: handle,
                _parent_station_handle: parent_station_handle,
                newly_journaled_aces: BTreeSet::new(),
            })
            .newly_journaled_aces
            .insert(tuple);
    }

    fn counts(&self) -> (usize, usize) {
        (
            self.objects.len(),
            self.objects
                .values()
                .map(|object| object.newly_journaled_aces.len())
                .sum(),
        )
    }

    fn entries(
        &self,
    ) -> Vec<(
        CurrentAceObjectKey,
        Arc<UserObjectHandle>,
        Option<Arc<UserObjectHandle>>,
        BTreeSet<CurrentAceTuple>,
    )> {
        self.objects
            .iter()
            .map(|(key, object)| {
                (
                    key.clone(),
                    object._handle.clone(),
                    object._parent_station_handle.clone(),
                    object.newly_journaled_aces.clone(),
                )
            })
            .collect()
    }
}

fn prune_absent_window_station_ace_rows(
    connection: &mut Connection,
) -> Result<Vec<(String, &'static str)>, BrokerFault> {
    let names = resolved_parent_station_names(connection)?;

    let mut outcomes = Vec::new();
    for name in names {
        let wide_name = name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        unsafe { SetLastError(0) };
        let station = unsafe { OpenWindowStationW(wide_name.as_ptr(), 0, READ_CONTROL) };
        if !station.is_null() {
            if unsafe { CloseWindowStation(station) } == 0 {
                return Err(BrokerFault::Unavailable);
            }
            outcomes.push((name, "stale-object-live"));
            continue;
        }
        if unsafe { GetLastError() } != ERROR_FILE_NOT_FOUND {
            // Access denied and all other failures leave the row intact and
            // stop startup because object liveness could not be established.
            return Err(BrokerFault::Unavailable);
        }

        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_journal_sqlite_error)?;
        let removed = transaction
            .execute(
                "DELETE FROM window_object_ace_ownership \
                 WHERE (object_kind='window_station' AND object_name=?1) \
                    OR (object_kind='desktop' AND identity_state='resolved' AND parent_station_name=?1)",
                params![name],
            )
            .map_err(map_journal_sqlite_error)?;
        transaction.commit().map_err(map_journal_sqlite_error)?;
        if removed > 0 {
            outcomes.push((name, "stale-object-absent"));
        }
    }
    Ok(outcomes)
}

const WORKLOAD_JOB_NAME_PREFIX: &str = "OzmaOS-Workload-";
const SE_KERNEL_OBJECT_TYPE: u32 = 6;

fn validate_workload_job_name(name: &str) -> Result<(), BrokerFault> {
    let Some(suffix) = name.strip_prefix(WORKLOAD_JOB_NAME_PREFIX) else {
        return Err(BrokerFault::Unavailable);
    };
    if suffix.len() != 32
        || !suffix
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(BrokerFault::Unavailable);
    }
    Ok(())
}

fn recover_named_workload_jobs(
    connection: &mut Connection,
    root: Option<&TrustedLaunchRoot>,
) -> Result<Vec<String>, BrokerFault> {
    let mut statement = connection
        .prepare(
            "SELECT workload_id,job_name FROM workload_records WHERE desired_phase='running' AND (job_name IS NOT NULL OR observation='active') ORDER BY workload_id",
        )
        .map_err(map_journal_sqlite_error)?;
    let rows = statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
        })
        .map_err(map_journal_sqlite_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_journal_sqlite_error)?;
    drop(statement);

    let drained_count = rows.len();
    let mut recovered = Vec::with_capacity(rows.len() + 1);
    let mut seen_names = BTreeSet::new();
    let mut opened_jobs = Vec::with_capacity(rows.len());
    let (preparing_jobs, missing_preparing) =
        preflight_preparing_keeper_jobs(connection, root, &mut seen_names)?;
    for (workload_id, stored_name) in &rows {
        let name = stored_name.as_deref().ok_or(BrokerFault::Unavailable)?;
        validate_workload_job_name(name)?;
        if !seen_names.insert(name.to_owned()) {
            return Err(BrokerFault::Unavailable);
        }
        let wide = name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        unsafe { SetLastError(0) };
        let handle = unsafe { OpenJobObjectW(JOB_OBJECT_RECOVERY_ACCESS, 0, wide.as_ptr()) };
        let Some(handle) = (!handle.is_null()).then_some(OwnedHandle(handle)) else {
            let error = unsafe { GetLastError() };
            #[cfg(test)]
            eprintln!("workload recovery stage=open_job name={name} error={error}");
            if error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND {
                return Err(BrokerFault::Unavailable);
            }
            return Err(map_win32_error(error));
        };
        if let Some(root) = root {
            if let Err(error) = verify_recovered_job_security(handle.0, root) {
                #[cfg(test)]
                eprintln!("workload recovery stage=job_security name={name} fault={error:?}");
                return Err(error);
            }
            if root.workload_token.is_some() {
                if let Err(error) = verify_restricted_token_cannot_open_job(name, root) {
                    #[cfg(test)]
                    eprintln!(
                        "workload recovery stage=restricted_token_open name={name} fault={error:?}"
                    );
                    return Err(error);
                }
            }
        }
        let before = match job_active_processes(handle.0) {
            Ok(active) => active,
            Err(error) => {
                #[cfg(test)]
                eprintln!("workload recovery stage=query_before name={name} fault={error:?}");
                return Err(error);
            }
        };
        opened_jobs.push((workload_id.clone(), name.to_owned(), handle, before));
    }

    for (workload_id, name, handle, before) in opened_jobs {
        let (terminated, after) = drain_recovered_job(handle.0, &name, before)?;
        recovered.push(format!(
            "startup:workload-job:recovered:name={name}:object=present:workload={workload_id}:active_processes_before={before}:terminated={terminated}:active_processes_after={after}"
        ));
    }
    let mut preparing_drained_names = Vec::with_capacity(preparing_jobs.len());
    for (name, handle, before) in preparing_jobs {
        let (terminated, after) = drain_recovered_job(handle.0, &name, before)?;
        preparing_drained_names.push(name.clone());
        recovered.push(format!(
            "startup:workload-job:preparing-drained:name={name}:object=present:active_processes_before={before}:terminated={terminated}:active_processes_after={after}"
        ));
    }

    if !rows.is_empty() {
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_journal_sqlite_error)?;
        for (workload_id, name) in &rows {
            let name = name.as_deref().ok_or(BrokerFault::Unavailable)?;
            enqueue_keeper_release(&transaction, name)?;
            let updated = transaction
                .execute(
                    "UPDATE workload_records SET observation='lost',failure=NULL,job_name=NULL WHERE workload_id=?1 AND desired_phase='running' AND job_name=?2",
                    params![workload_id, name],
                )
                .map_err(map_journal_sqlite_error)?;
            if updated != 1 {
                return Err(BrokerFault::Uncertain);
            }
        }
        transaction.commit().map_err(map_journal_sqlite_error)?;
    }
    if !missing_preparing.is_empty() || !preparing_drained_names.is_empty() {
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_journal_sqlite_error)?;
        for name in missing_preparing {
            transaction
                .execute(
                    "DELETE FROM workload_keeper_releases WHERE job_name=?1 AND state='preparing'",
                    [&name],
                )
                .map_err(map_journal_sqlite_error)?;
        }
        for name in preparing_drained_names {
            let updated = transaction
                .execute(
                    "UPDATE workload_keeper_releases SET state='release_pending' WHERE job_name=?1 AND state='preparing'",
                    [&name],
                )
                .map_err(map_journal_sqlite_error)?;
            if updated != 1 {
                return Err(BrokerFault::Uncertain);
            }
        }
        transaction.commit().map_err(map_journal_sqlite_error)?;
    }
    drain_keeper_release_outbox(connection, None)?;
    recovered.push(format!(
        "startup:workload-jobs:drained:count={drained_count}"
    ));
    Ok(recovered)
}

fn preflight_preparing_keeper_jobs(
    connection: &Connection,
    root: Option<&TrustedLaunchRoot>,
    seen_names: &mut BTreeSet<String>,
) -> Result<(Vec<(String, OwnedHandle, u32)>, Vec<String>), BrokerFault> {
    let mut statement = connection
        .prepare(
            "SELECT job_name FROM workload_keeper_releases WHERE state='preparing' ORDER BY job_name",
        )
        .map_err(map_journal_sqlite_error)?;
    let names = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(map_journal_sqlite_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_journal_sqlite_error)?;
    drop(statement);

    let mut opened = Vec::with_capacity(names.len());
    let mut missing = Vec::new();
    for name in names {
        validate_workload_job_name(&name)?;
        if !seen_names.insert(name.clone()) {
            return Err(BrokerFault::Unavailable);
        }
        let wide = name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        unsafe { SetLastError(0) };
        let handle = unsafe { OpenJobObjectW(JOB_OBJECT_RECOVERY_ACCESS, 0, wide.as_ptr()) };
        let Some(handle) = (!handle.is_null()).then_some(OwnedHandle(handle)) else {
            let error = unsafe { GetLastError() };
            if error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND {
                missing.push(name);
                continue;
            }
            return Err(map_win32_error(error));
        };
        if let Some(root) = root {
            verify_recovered_job_security(handle.0, root)?;
            if root.workload_token.is_some() {
                verify_restricted_token_cannot_open_job(&name, root)?;
            }
        }
        let before = job_active_processes(handle.0)?;
        opened.push((name, handle, before));
    }
    Ok((opened, missing))
}

fn drain_recovered_job(job: HANDLE, name: &str, before: u32) -> Result<(bool, u32), BrokerFault> {
    #[cfg(not(test))]
    let _ = name;
    let terminated = before != 0;
    if terminated && unsafe { TerminateJobObject(job, 1) } == 0 {
        let error = unsafe { GetLastError() };
        #[cfg(test)]
        eprintln!("workload recovery stage=terminate name={name} error={error}");
        return Err(map_win32_error(error));
    }
    if terminated {
        wait_for_job_empty_until(
            job,
            std::time::Instant::now() + std::time::Duration::from_secs(30),
        )?;
    }
    let after = match job_active_processes(job) {
        Ok(active) => active,
        Err(error) => {
            #[cfg(test)]
            eprintln!("workload recovery stage=query_after name={name} fault={error:?}");
            return Err(error);
        }
    };
    if after != 0 {
        return Err(BrokerFault::Uncertain);
    }
    Ok((terminated, after))
}

fn enqueue_keeper_release(
    transaction: &rusqlite::Transaction<'_>,
    job_name: &str,
) -> Result<(), BrokerFault> {
    validate_workload_job_name(job_name)?;
    transaction
        .execute(
            "INSERT INTO workload_keeper_releases(job_name,state) VALUES(?1,'release_pending') ON CONFLICT(job_name) DO UPDATE SET state='release_pending'",
            [job_name],
        )
        .map_err(map_journal_sqlite_error)?;
    Ok(())
}

fn insert_keeper_preparing_intent(
    journal: &Arc<Mutex<Connection>>,
    job_name: &str,
) -> Result<(), BrokerFault> {
    validate_workload_job_name(job_name)?;
    let mut connection = journal.lock().map_err(|_| BrokerFault::Unavailable)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_journal_sqlite_error)?;
    transaction
        .execute(
            "INSERT INTO workload_keeper_releases(job_name,state) VALUES(?1,'preparing')",
            [job_name],
        )
        .map_err(map_journal_sqlite_error)?;
    transaction.commit().map_err(map_journal_sqlite_error)
}

fn drain_keeper_release_outbox(
    connection: &mut Connection,
    keeper_process: Option<HANDLE>,
) -> Result<(), BrokerFault> {
    let mut statement = connection
        .prepare("SELECT job_name FROM workload_keeper_releases WHERE state='release_pending' ORDER BY job_name")
        .map_err(map_journal_sqlite_error)?;
    let names = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(map_journal_sqlite_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_journal_sqlite_error)?;
    drop(statement);
    if names.len() > WORKLOAD_SQLITE_MAX_RECORDS as usize {
        return Err(BrokerFault::Unavailable);
    }
    for name in names {
        validate_workload_job_name(&name)?;
        maybe_crash_after_keeper_release_pending(connection, &name)?;
        let event_present = signal_named_keeper_release(&name)?;
        maybe_crash_after_keeper_release_signaled(
            connection,
            &name,
            event_present,
            keeper_process,
        )?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_journal_sqlite_error)?;
        transaction
            .execute(
                "DELETE FROM workload_keeper_releases WHERE job_name=?1",
                [&name],
            )
            .map_err(map_journal_sqlite_error)?;
        transaction.commit().map_err(map_journal_sqlite_error)?;
        #[cfg(debug_assertions)]
        {
            let database_path: String = connection
                .query_row("PRAGMA database_list", [], |row| row.get(2))
                .map_err(map_journal_sqlite_error)?;
            if !database_path.is_empty() {
                let name_sha256 = Sha256::digest(name.as_bytes())
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>();
                let release_trace = if event_present {
                    format!(
                        "workload-keeper-release:signaled:name_sha256={name_sha256}:event=present:outbox=deleted"
                    )
                } else {
                    format!(
                        "workload-keeper-release:reconciled:name_sha256={name_sha256}:event=missing:outbox=deleted"
                    )
                };
                append_ace_journal_startup_trace(Path::new(&database_path), &release_trace);
            }
        }
    }
    Ok(())
}

fn persist_keeper_release_after_drain(
    connection: &mut Connection,
    job_name: &str,
    keeper_process: Option<HANDLE>,
) -> Result<(), BrokerFault> {
    validate_workload_job_name(job_name)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_journal_sqlite_error)?;
    transaction
        .execute(
            "UPDATE workload_records SET observation='lost',failure=NULL,job_name=NULL WHERE desired_phase='running' AND job_name=?1",
            [job_name],
        )
        .map_err(map_journal_sqlite_error)?;
    enqueue_keeper_release(&transaction, job_name)?;
    transaction.commit().map_err(map_journal_sqlite_error)?;
    drain_keeper_release_outbox(connection, keeper_process)
}

fn verify_recovered_job_security(job: HANDLE, root: &TrustedLaunchRoot) -> Result<(), BrokerFault> {
    let token = root.workload_token.as_ref();
    let mut owner = null_mut();
    let mut group = null_mut();
    let mut dacl = null_mut();
    let mut descriptor = null_mut();
    let status = unsafe {
        GetSecurityInfo(
            job,
            SE_KERNEL_OBJECT_TYPE,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            &mut group,
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 || descriptor.is_null() || owner.is_null() || group.is_null() || dacl.is_null() {
        #[cfg(test)]
        eprintln!("workload recovery stage=get_security_info status={status} descriptor_null={} owner_null={} group_null={} dacl_null={}", descriptor.is_null(), owner.is_null(), group.is_null(), dacl.is_null());
        if !descriptor.is_null() {
            unsafe { LocalFree(descriptor) };
        }
        return Err(BrokerFault::Unavailable);
    }
    let descriptor = LocalSecurityDescriptor(descriptor);
    let owner_sid = copied_sid(owner).map_err(|error| {
        #[cfg(test)]
        eprintln!("workload recovery stage=owner_sid_copy fault={error:?}");
        error
    })?;
    let process_sid = current_process_user_sid().map_err(|error| {
        #[cfg(test)]
        eprintln!("workload recovery stage=process_sid fault={error:?}");
        error
    })?;
    if owner_sid != process_sid {
        #[cfg(test)]
        eprintln!("workload recovery stage=owner_sid mismatch");
        return Err(BrokerFault::Denied);
    }
    let absolute = absolute_security_descriptor(descriptor.0, "recovered workload Job Object")
        .map_err(|error| {
            #[cfg(test)]
            eprintln!("workload recovery stage=absolute_descriptor fault={error:?}");
            error
        })?;
    let mapping = GENERIC_MAPPING {
        GenericRead: 0x0002_0004,
        GenericWrite: 0x0002_000b,
        GenericExecute: 0x0012_0000,
        GenericAll: JOB_OBJECT_ALL_ACCESS_MASK,
    };
    if let Some(token) = token {
        let token = duplicate_token_for_access_check(token.handle()).map_err(|error| {
            #[cfg(test)]
            eprintln!("workload recovery stage=duplicate_workload_token fault={error:?}");
            error
        })?;
        check_access_denied(
            absolute.descriptor(),
            token.0,
            &mapping,
            JOB_OBJECT_ALL_ACCESS_MASK,
            "recovered restricted workload Job Object access",
        )
    } else {
        // Legacy/inherited-token roots do not have a separate workload token.
        // Prove that the current service identity owns the object and can
        // perform exactly the recovery operations instead of skipping checks.
        let service = open_current_impersonation_token().map_err(|error| {
            #[cfg(test)]
            eprintln!("workload recovery stage=inherited_service_token fault={error:?}");
            error
        })?;
        check_access_granted(
            absolute.descriptor(),
            service.0,
            &mapping,
            JOB_OBJECT_RECOVERY_ACCESS,
            "inherited service Job Object recovery access",
        )
    }
}

fn duplicate_token_for_access_check(token: HANDLE) -> Result<OwnedHandle, BrokerFault> {
    let mut impersonation = null_mut();
    if unsafe { DuplicateToken(token, SecurityImpersonation, &mut impersonation) } == 0
        || impersonation.is_null()
    {
        return Err(last_error());
    }
    Ok(OwnedHandle(impersonation))
}

fn verify_restricted_token_cannot_open_job(
    name: &str,
    root: &TrustedLaunchRoot,
) -> Result<u32, BrokerFault> {
    let Some(token) = root.workload_token.as_ref() else {
        return if root.test_acl_bypass() {
            Ok(0)
        } else {
            Err(BrokerFault::Unavailable)
        };
    };
    let wide = name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    if unsafe { ImpersonateLoggedOnUser(token.handle()) } == 0 {
        return Err(last_error());
    }
    unsafe { SetLastError(0) };
    let opened = unsafe { OpenJobObjectW(JOB_OBJECT_ALL_ACCESS_MASK, 0, wide.as_ptr()) };
    let open_error = if opened.is_null() {
        unsafe { GetLastError() }
    } else {
        unsafe { CloseHandle(opened) };
        0
    };
    let reverted = unsafe { RevertToSelf() } != 0;
    if !reverted {
        return Err(last_error());
    }
    if !opened.is_null() || open_error != windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED {
        return Err(BrokerFault::Denied);
    }
    Ok(open_error)
}

fn resolved_parent_station_names(connection: &Connection) -> Result<Vec<String>, BrokerFault> {
    let mut statement = connection
        .prepare(
            "SELECT DISTINCT parent_station_name FROM window_object_ace_ownership \
             WHERE identity_state='resolved' ORDER BY parent_station_name",
        )
        .map_err(map_journal_sqlite_error)?;
    let rows = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(map_journal_sqlite_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_journal_sqlite_error)?;
    Ok(rows)
}

#[cfg(debug_assertions)]
fn append_ace_journal_startup_trace(database_path: &Path, stage: &str) {
    use std::io::Write;
    let trace_path = database_path.with_extension("startup-trace");
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(trace_path)
    {
        let _ = writeln!(file, "{stage}");
    }
}

impl WindowsWorkloadProcessManager {
    fn shutdown_trace(&self, stage: &str) {
        #[cfg(debug_assertions)]
        if let Some(path) = self.journal_path.as_deref() {
            let trace_path = path.with_extension("shutdown-trace");
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(trace_path)
            {
                use std::io::Write;
                let _ = writeln!(file, "{stage}");
            }
        }
        #[cfg(not(debug_assertions))]
        let _ = stage;
    }

    /// Close workload admission and drain every process group owned by this
    /// manager before its bridge and journal are dropped. All waits share the
    /// supplied absolute service-stop deadline.
    pub fn shutdown(&self, deadline: std::time::Instant) -> Result<(), String> {
        self.shutdown_trace("shutdown:begin");
        let groups = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| "workload state lock is poisoned".to_owned())?;
            state.shutting_down = true;
            self.shutdown_trace("shutdown:admission-closed");
            if !state.reservations.is_empty()
                || !state.reserved_workloads.is_empty()
                || state.records.values().any(|record| {
                    record.transient_phase.is_some()
                        || (record.observation == PersistedObservation::Active
                            && record.process_group.is_none())
                })
            {
                self.shutdown_trace("shutdown:failed:uncertain-manager-state");
                return Err("workload manager has in-flight or uncertain state".into());
            }
            state
                .records
                .values()
                .filter_map(|record| record.process_group.clone())
                .collect::<Vec<_>>()
        };

        let groups_len = groups.len();
        self.shutdown_trace(&format!("shutdown:drain:start:groups={groups_len}"));
        for group in groups {
            if std::time::Instant::now() >= deadline {
                self.shutdown_trace("shutdown:failed:deadline-before-job");
                return Err("workload drain deadline expired before job termination".into());
            }
            let active = job_active_processes(group.job.0).map_err(|error| {
                self.shutdown_trace(&format!("shutdown:failed:job-query-before:{error:?}"));
                format!("query workload job before drain failed: {error:?}")
            })?;
            self.shutdown_trace(&format!("shutdown:job:start:active_processes={active}"));
            terminate_process_tree_until(&group, deadline).map_err(|error| {
                self.shutdown_trace(&format!("shutdown:failed:job-terminate-or-wait:{error:?}"));
                format!("workload job drain failed: {error:?}")
            })?;
            let active = job_active_processes(group.job.0).map_err(|error| {
                self.shutdown_trace(&format!("shutdown:failed:job-query-after:{error:?}"));
                format!("query workload job after drain failed: {error:?}")
            })?;
            if active != 0 {
                self.shutdown_trace(&format!(
                    "shutdown:failed:job-not-empty:active_processes={active}"
                ));
                return Err("workload job remained nonempty after termination".into());
            }
            self.shutdown_trace("shutdown:job:drained:active_processes=0");
            self.release_drained_group_keeper(&group).map_err(|error| {
                self.shutdown_trace(&format!(
                    "shutdown:failed:keeper-release:{error:?}:job={}",
                    group.job_name
                ));
                format!("workload keeper release failed: {error:?}")
            })?;
            self.shutdown_trace(&format!(
                "shutdown:keeper-release:complete:job={}",
                group.job_name
            ));
            if std::time::Instant::now() > deadline {
                self.shutdown_trace("shutdown:failed:deadline-after-job");
                return Err("workload drain deadline expired after job became empty".into());
            }
            self.shutdown_trace("shutdown:job:empty:process_signaled=true:active_processes=0");
        }
        self.shutdown_trace(&format!("shutdown:drain:complete:groups={}", groups_len));
        let ownership = self
            .current_ace_ownership
            .lock()
            .map_err(|_| "current ACE ownership state is poisoned".to_owned())?;
        let (tracked_object_count, tracked_ace_count) = ownership.counts();
        let entries = ownership.entries();
        drop(ownership);
        if !entries.is_empty() {
            // Submit holds this same process-wide guard while changing the
            // current station/desktop DACLs. Shutdown has closed admission and
            // drained all reserved submissions before taking it here.
            let _window_station_guard = lock_process_window_station()
                .map_err(|_| "window-station serialization lock is unavailable".to_owned())?;
            let journal = self
                .journal
                .as_ref()
                .ok_or_else(|| "ACE cleanup journal is unavailable".to_owned())?;
            let mut removed_total = 0usize;
            for (key, handle, parent_station_handle, tuples) in &entries {
                let mut cleanup_stage = "begin";
                let result = cleanup_current_manager_ace_object(
                    journal,
                    key,
                    handle,
                    parent_station_handle.as_ref(),
                    tuples,
                    &mut |stage| cleanup_stage = stage,
                )
                .map_err(|error| {
                    self.shutdown_trace(&format!(
                        "shutdown:ace-cleanup:failed:kind={}:parent={}:object={}:stage={cleanup_stage}:error={error:?}",
                        key.object_kind.as_journal_name(),
                        key.parent_station_name,
                        key.object_name
                    ));
                    format!("owned window-object ACE cleanup failed: {error:?}")
                })?;
                removed_total += result.removed_aces;
                self.shutdown_trace(&format!(
                    "shutdown:ace-cleanup:object:kind={}:parent={}:object={}:tracked={}:removed={}:readback=passed:baseline-preserved=true",
                    key.object_kind.as_journal_name(),
                    key.parent_station_name,
                    key.object_name,
                    tuples.len(),
                    result.removed_aces
                ));
            }
            self.shutdown_trace(&format!(
                "shutdown:ace-cleanup:complete:objects={}:aces={removed_total}:tracked-objects={tracked_object_count}:tracked-aces={tracked_ace_count}:baseline-preserved=true",
                entries.len(),
            ));
        } else {
            self.shutdown_trace(
                "shutdown:ace-cleanup:complete:objects=0:aces=0:baseline-preserved=true",
            );
        }
        Ok(())
    }

    fn submit_trace(&self, stage: &str) {
        #[cfg(debug_assertions)]
        if let Some(path) = self.journal_path.as_deref() {
            let trace_path = path.with_extension("submit-trace");
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(trace_path)
            {
                use std::io::Write;
                let _ = writeln!(file, "{stage}");
            }
        }
        #[cfg(not(debug_assertions))]
        let _ = stage;
    }

    fn get_trace(&self, stage: &str) {
        #[cfg(debug_assertions)]
        if let Some(path) = self.journal_path.as_deref() {
            let trace_path = path.with_extension("get-trace");
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(trace_path)
            {
                use std::io::Write;
                let _ = writeln!(file, "{stage}");
            }
        }
        #[cfg(not(debug_assertions))]
        let _ = stage;
    }

    fn scoped_to_authorized_session(&self, session: &super::AuthorizedWindowsSession) -> Self {
        let mut scoped = self.clone();
        let entries = session
            .allowed_workload_artifact_digests
            .iter()
            .filter_map(|digest| {
                self.registry
                    .entries
                    .get(digest)
                    .cloned()
                    .map(|launch| (digest.clone(), launch))
            })
            .collect::<Vec<_>>();
        self.submit_trace(&format!(
            "session-scope:allowed-digests={},registry-matches={}",
            session.allowed_workload_artifact_digests.len(),
            entries.len()
        ));
        let registry = match &self.registry.trusted_root {
            Some(root) => NativeProcessLaunchRegistry::with_trusted_root(root.clone(), entries),
            None => NativeProcessLaunchRegistry::new(entries),
        }
        .with_max_active_workloads(self.registry.max_active_workloads);
        #[cfg(debug_assertions)]
        let registry = if let Some(context) = &self.registry.candidate_boundary_probe {
            let registry = registry.with_candidate_boundary_probe(
                context.pipe_dacl_sddl.clone(),
                context.service_name.clone(),
            );
            let registry = if let Some(phase) = context.ace_journal_crash_point {
                registry.with_ace_journal_crash_probe(match phase {
                    AceJournalCrashPoint::PendingPersisted => "pending_persisted",
                    AceJournalCrashPoint::DaclWritten => "dacl_written",
                })
            } else {
                registry
            };
            if context.private_window_objects {
                registry.with_private_window_objects_probe()
            } else {
                registry
            }
        } else {
            registry
        };
        scoped.registry = Arc::new(registry);
        scoped
    }

    pub fn new(registry: NativeProcessLaunchRegistry) -> Self {
        Self {
            registry: Arc::new(registry),
            state: Arc::new(Mutex::new(State::default())),
            changed: Arc::new(Condvar::new()),
            journal: None,
            journal_path: None,
            _open_lock: None,
            _database_path_lease: None,
            current_ace_ownership: Arc::new(Mutex::new(CurrentManagerAceOwnership::default())),
            #[cfg(test)]
            test_hooks: Arc::new(TestHooks::default()),
        }
    }

    #[cfg(test)]
    pub(super) fn launch_count_for_test(&self) -> usize {
        self.test_hooks
            .launch_count
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(super) fn image_verification_attempts_for_test(&self) -> usize {
        self.test_hooks
            .image_verification_attempts
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Open a service-owned workload journal. The path is explicit trusted
    /// configuration and is never accepted from a workload request. A
    /// lifetime lease pins the database leaf and all ancestors against
    /// replacement while SQLite reopens the configured path. WAL/SHM sidecars
    /// receive separate before/after policy checks; FULL sync is not a
    /// power-loss qualification.
    pub fn open_sqlite(
        path: impl AsRef<Path>,
        registry: NativeProcessLaunchRegistry,
    ) -> Result<Self, BrokerFault> {
        let path = path.as_ref();
        let (database_path_lease, database_existed) =
            pin_sqlite_database_path(path, true).map_err(map_private_settings_error)?;
        // A no-sharing service lock prevents a second manager from confusing
        // still-live handles with a previous process's Lost workloads.
        let open_lock = acquire_workload_open_lock(path)?;
        let mut connection = open_workload_database(path, &database_path_lease, database_existed)?;
        // Validate every durable workload and receipt before recovery has any
        // process-tree side effects. A corrupt journal must not be partially
        // rewritten to Lost merely because a later row fails validation.
        let _validated_state = load_workload_state(&mut connection, false)?;
        let recovered_jobs =
            recover_named_workload_jobs(&mut connection, registry.trusted_root.as_deref())?;
        #[cfg(debug_assertions)]
        for marker in &recovered_jobs {
            append_ace_journal_startup_trace(path, marker);
        }
        #[cfg(not(debug_assertions))]
        let _ = recovered_jobs;
        let station_rows = prune_absent_window_station_ace_rows(&mut connection)?;
        #[cfg(debug_assertions)]
        for (name, outcome) in &station_rows {
            append_ace_journal_startup_trace(
                path,
                &format!("startup:window-station:ace-journal={outcome}:object={name}"),
            );
        }
        #[cfg(not(debug_assertions))]
        let _ = station_rows;
        let state = load_workload_state(&mut connection, true)?;
        Ok(Self {
            registry: Arc::new(registry),
            state: Arc::new(Mutex::new(state)),
            changed: Arc::new(Condvar::new()),
            journal: Some(Arc::new(Mutex::new(connection))),
            journal_path: Some(path.to_path_buf()),
            _open_lock: Some(Arc::new(open_lock)),
            _database_path_lease: Some(Arc::new(database_path_lease)),
            current_ace_ownership: Arc::new(Mutex::new(CurrentManagerAceOwnership::default())),
            #[cfg(test)]
            test_hooks: Arc::new(TestHooks::default()),
        })
    }

    fn reserve_submit(
        &self,
        binding: Binding,
        key: ReplayKey,
        request_hash: [u8; 32],
        request: &WorkloadSubmitRequest,
    ) -> Result<ReservationDecision, BrokerFault> {
        loop {
            let mut state = self.state.lock().map_err(|_| BrokerFault::Unavailable)?;
            if state.shutting_down {
                return Err(BrokerFault::Unavailable);
            }
            if let Some(replay) = state.replay.get(&key) {
                return Ok(ReservationDecision::Replay(replay_result(
                    replay,
                    request_hash,
                )?));
            }
            if let Some(reservation) = state.reservations.get(&key) {
                if reservation.request_hash != request_hash {
                    return Err(BrokerFault::InvalidRequest);
                }
                if reservation.uncertain {
                    drop(state);
                    self.reconcile_uncertain_submit(&key, request_hash, request)?;
                    continue;
                }
                #[cfg(test)]
                if let Some(gate) = self
                    .test_hooks
                    .submit_reservation_wait_gate
                    .lock()
                    .unwrap()
                    .as_ref()
                {
                    gate.signal_entered();
                }
                state = self.wait_for_reservation(state)?;
                drop(state);
                continue;
            }
            if let Some(existing_key) = state.reserved_workloads.get(&request.workload_id) {
                let existing = state
                    .reservations
                    .get(existing_key)
                    .ok_or(BrokerFault::Uncertain)?;
                return Err(if existing.binding == binding {
                    BrokerFault::Conflict
                } else {
                    BrokerFault::NotFound
                });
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
            ensure_reservation_capacity(&state, true, None, self.registry.max_active_workloads)?;
            let desired = WorkloadGetDesired {
                id: request.workload_id.clone(),
                revision: 1,
                backend: WorkloadBackend::NativeProcess,
                phase: WorkloadDesiredPhase::Running,
                artifact_digest: request.artifact_digest.clone(),
                requirements: WorkloadRequirements::default(),
                admission_reservation_id: None,
            };
            let reservation = Reservation {
                token: next_reservation_token(&mut state)?,
                key: key.clone(),
                request_hash,
                workload_id: request.workload_id.clone(),
                binding: binding.clone(),
                phase: WorkloadObservedPhase::Starting,
                desired: Some(desired),
                uncertain: false,
            };
            state
                .reserved_workloads
                .insert(request.workload_id.clone(), key.clone());
            state.reservations.insert(key, reservation.clone());
            return Ok(ReservationDecision::Acquired(reservation));
        }
    }

    fn reserve_stop(
        &self,
        binding: Binding,
        key: ReplayKey,
        request_hash: [u8; 32],
        request: &WorkloadStopRequest,
    ) -> Result<ReservationDecision, BrokerFault> {
        loop {
            let mut state = self.state.lock().map_err(|_| BrokerFault::Unavailable)?;
            if state.shutting_down {
                return Err(BrokerFault::Unavailable);
            }
            if let Some(replay) = state.replay.get(&key) {
                return Ok(ReservationDecision::Replay(replay_result(
                    replay,
                    request_hash,
                )?));
            }
            if let Some(reservation) = state.reservations.get(&key) {
                if reservation.request_hash != request_hash {
                    return Err(BrokerFault::InvalidRequest);
                }
                #[cfg(test)]
                if let Some(gate) = self
                    .test_hooks
                    .stop_reservation_wait_gate
                    .lock()
                    .unwrap()
                    .as_ref()
                {
                    gate.signal_entered();
                }
                state = self.wait_for_reservation(state)?;
                drop(state);
                continue;
            }
            if let Some(existing_key) = state.reserved_workloads.get(&request.workload_id) {
                let existing = state
                    .reservations
                    .get(existing_key)
                    .ok_or(BrokerFault::Uncertain)?;
                return Err(if existing.binding == binding {
                    BrokerFault::Conflict
                } else {
                    BrokerFault::NotFound
                });
            }
            let record = state
                .records
                .get(&request.workload_id)
                .ok_or(BrokerFault::NotFound)?;
            if record.binding != binding {
                return Err(BrokerFault::NotFound);
            }
            if record.desired.revision != request.expected_workload_revision {
                return Err(BrokerFault::Conflict);
            }
            record
                .desired
                .revision
                .checked_add(1)
                .filter(|revision| *revision <= i64::MAX as u64)
                .ok_or(BrokerFault::Unavailable)?;
            if state.store_revision >= i64::MAX as u64 {
                return Err(BrokerFault::Unavailable);
            }
            ensure_reservation_capacity(
                &state,
                false,
                Some(&request.workload_id),
                self.registry.max_active_workloads,
            )?;
            let token = next_reservation_token(&mut state)?;
            let reservation = Reservation {
                token,
                key: key.clone(),
                request_hash,
                workload_id: request.workload_id.clone(),
                binding: binding.clone(),
                phase: WorkloadObservedPhase::Stopping,
                desired: None,
                uncertain: false,
            };
            state
                .reserved_workloads
                .insert(request.workload_id.clone(), key.clone());
            state.reservations.insert(key, reservation.clone());
            state
                .records
                .get_mut(&request.workload_id)
                .ok_or(BrokerFault::Uncertain)?
                .transient_phase = Some(WorkloadObservedPhase::Stopping);
            return Ok(ReservationDecision::Acquired(reservation));
        }
    }

    fn wait_for_reservation<'a>(
        &self,
        state: std::sync::MutexGuard<'a, State>,
    ) -> Result<std::sync::MutexGuard<'a, State>, BrokerFault> {
        let (state, result) = self
            .changed
            .wait_timeout(state, std::time::Duration::from_secs(30))
            .map_err(|_| BrokerFault::Unavailable)?;
        if result.timed_out() {
            Err(BrokerFault::Uncertain)
        } else {
            Ok(state)
        }
    }

    fn reconcile_uncertain_submit(
        &self,
        key: &ReplayKey,
        request_hash: [u8; 32],
        request: &WorkloadSubmitRequest,
    ) -> Result<(), BrokerFault> {
        let durable = if let Some(connection) = &self.journal {
            let connection = connection.lock().map_err(|_| BrokerFault::Unavailable)?;
            let receipt = read_replay(&connection, key)?;
            let record = if receipt.is_some() {
                let (binding, revision, phase, _) =
                    read_record_revision(&connection, &request.workload_id)?;
                Some((binding, revision, phase, read_store_revision(&connection)?))
            } else {
                None
            };
            Some((receipt, record))
        } else {
            None
        };

        let is_durable = durable.is_some();
        let mut state = self.state.lock().map_err(|_| BrokerFault::Unavailable)?;
        if let Some(replay) = state.replay.get(key) {
            replay_result(replay, request_hash)?;
            return Ok(());
        }
        let reservation = state
            .reservations
            .get(key)
            .cloned()
            .ok_or(BrokerFault::Uncertain)?;
        if reservation.request_hash != request_hash {
            return Err(BrokerFault::InvalidRequest);
        }
        if let Some((Some(receipt), Some((binding, revision, phase, store_revision)))) = durable {
            if binding != reservation.binding {
                return Err(BrokerFault::Uncertain);
            }
            let mut response = replay_result(&receipt, request_hash)?;
            response.replayed = false;
            state.store_revision = store_revision;
            state
                .records
                .entry(request.workload_id.clone())
                .or_insert_with(|| Record {
                    binding,
                    desired: WorkloadGetDesired {
                        id: request.workload_id.clone(),
                        revision,
                        backend: WorkloadBackend::NativeProcess,
                        phase,
                        artifact_digest: request.artifact_digest.clone(),
                        requirements: WorkloadRequirements::default(),
                        admission_reservation_id: None,
                    },
                    process_group: None,
                    observation: PersistedObservation::Lost,
                    transient_phase: None,
                });
            state.replay.insert(
                key.clone(),
                ReplayReceipt {
                    request_hash,
                    response,
                },
            );
            remove_reservation(&mut state, &reservation);
        } else if is_durable {
            // No receipt means the transaction did not commit. The failed
            // call has returned and dropped its staged job handles.
            remove_reservation(&mut state, &reservation);
        } else if let Some((record_binding, revision)) = state
            .records
            .get(&request.workload_id)
            .map(|record| (record.binding.clone(), record.desired.revision))
        {
            if record_binding != reservation.binding {
                return Err(BrokerFault::Uncertain);
            }
            let response = mutation_response(state.store_revision, revision, false);
            state.replay.insert(
                key.clone(),
                ReplayReceipt {
                    request_hash,
                    response,
                },
            );
            remove_reservation(&mut state, &reservation);
        } else {
            remove_reservation(&mut state, &reservation);
        }
        drop(state);
        self.changed.notify_all();
        Ok(())
    }

    fn release_reservation(&self, reservation: &Reservation, keep_stopping: bool) {
        if let Ok(mut state) = self.state.lock() {
            remove_reservation(&mut state, reservation);
            if !keep_stopping {
                if let Some(record) = state.records.get_mut(&reservation.workload_id) {
                    if record.transient_phase == Some(WorkloadObservedPhase::Stopping) {
                        record.transient_phase = None;
                    }
                }
            }
        }
        self.changed.notify_all();
    }

    fn release_drained_group_keeper(&self, group: &ProcessGroup) -> Result<(), BrokerFault> {
        if let Some(journal) = &self.journal {
            let mut connection = journal.lock().map_err(|_| BrokerFault::Unavailable)?;
            persist_keeper_release_after_drain(
                &mut connection,
                &group.job_name,
                group._keeper.as_ref().map(|keeper| keeper._process.0),
            )
        } else if let Some(keeper) = group._keeper.as_ref() {
            keeper.release()
        } else {
            Ok(())
        }
    }

    fn run_submit(
        &self,
        reservation: &Reservation,
        request: &WorkloadSubmitRequest,
    ) -> Result<WorkloadMutationResponse, BrokerFault> {
        self.submit_trace(&format!("submit:start:digest={}", request.artifact_digest));
        let root = match self.registry.trusted_root.as_deref() {
            Some(root) => root,
            None => {
                self.submit_trace("submit:trusted-root:missing");
                return Err(BrokerFault::Unavailable);
            }
        };
        self.submit_trace("submit:trusted-root:ready");
        let launch = match self.registry.entries.get(&request.artifact_digest) {
            Some(launch) => launch,
            None => {
                self.submit_trace("submit:registry-entry:missing");
                return Err(BrokerFault::Denied);
            }
        };
        self.submit_trace("submit:registry-entry:found");
        // Validate host policy before opening or hashing the artifact.
        launch.resource_limits.validate()?;
        #[cfg(test)]
        let image_gate = self.test_hooks.image_gate.lock().unwrap().clone();
        // Hashing, process creation and job assignment run without State or
        // SQLite locks. The process remains suspended until after commit.
        #[cfg(test)]
        self.test_hooks
            .image_verification_attempts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.submit_trace("submit:image-verification:start");
        let _verified_image = match verify_image_digest(
            root,
            launch,
            &request.artifact_digest,
            #[cfg(test)]
            image_gate.as_deref(),
            &mut |stage| self.submit_trace(&format!("submit:image:{stage}")),
        ) {
            Ok(image) => {
                self.submit_trace("submit:image-verification:ready");
                image
            }
            Err(error) => {
                self.submit_trace(&format!("submit:image-verification:error:{error:?}"));
                return Err(error);
            }
        };
        self.submit_trace("submit:process-creation:start");
        let staged = match create_contained_suspended(
            launch,
            root,
            self.journal_path.as_deref(),
            self.journal.as_ref(),
            &self.current_ace_ownership,
            #[cfg(debug_assertions)]
            self.registry.candidate_boundary_probe.as_ref(),
            &mut |stage| self.submit_trace(&format!("submit:process:{stage}")),
        ) {
            Ok(staged) => {
                self.submit_trace("submit:process-creation:ready");
                staged
            }
            Err(error) => {
                self.submit_trace(&format!("submit:process-creation:error:{error:?}"));
                return Err(error);
            }
        };
        #[cfg(test)]
        self.test_hooks
            .launch_count
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (group, thread) = staged.into_process_group();
        let commit = if let Some(connection) = &self.journal {
            let path = self
                .journal_path
                .as_deref()
                .ok_or(BrokerFault::Unavailable)?;
            validate_workload_journal_path(path)?;
            let result = {
                let mut connection = connection.lock().map_err(|_| BrokerFault::Unavailable)?;
                commit_durable_submit(&mut connection, reservation, request, &group.job_name)
            };
            result
        } else {
            commit_memory_submit(&self.state, reservation, request)
        };
        self.submit_trace(match &commit {
            Ok(_) => "submit:journal-commit:ready",
            Err(_) => "submit:journal-commit:error",
        });
        let response = match commit {
            Ok(SubmitCommit::Committed(response)) => {
                self.submit_trace(&format!(
                    "submit:job-identity:persisted:name={}:hex_safe=true",
                    group.job_name
                ));
                response
            }
            Ok(SubmitCommit::Replay(response)) => {
                drop(thread);
                terminate_process_tree(&group, std::time::Duration::from_secs(30))?;
                self.release_drained_group_keeper(&group)?;
                return Ok(WorkloadMutationResponse {
                    replayed: true,
                    ..response
                });
            }
            Err(error) => {
                drop(thread);
                if terminate_process_tree(&group, std::time::Duration::from_secs(30)).is_err() {
                    return Err(BrokerFault::Uncertain);
                }
                self.release_drained_group_keeper(&group)?;
                return Err(error);
            }
        };

        #[cfg(test)]
        if self
            .test_hooks
            .fail_after_submit_commit
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            // Simulate losing the in-memory publication result after the
            // durable receipt committed. Dropping the suspended job kills it.
            return Err(BrokerFault::Uncertain);
        }

        #[cfg(test)]
        let submit_commit_gate = self.test_hooks.submit_commit_gate.lock().unwrap().clone();
        #[cfg(test)]
        if let Some(gate) = submit_commit_gate {
            gate.block();
        }

        publish_submit_record(&self.state, reservation, request, group.clone(), &response)?;
        self.submit_trace("submit:process:resume:start");
        let resumed = resume_thread(thread);
        self.submit_trace(if resumed {
            "submit:process:resume:ready"
        } else {
            "submit:process:resume:failed"
        });
        let (observation, retain_group) = if resumed {
            (PersistedObservation::Active, true)
        } else if terminate_process_tree(&group, std::time::Duration::from_secs(30)).is_ok() {
            self.release_drained_group_keeper(&group)?;
            (PersistedObservation::Failed, false)
        } else {
            (PersistedObservation::Failed, true)
        };
        finalize_submit_record(
            &self.state,
            reservation,
            observation,
            retain_group.then_some(group),
            &response,
        )?;
        self.changed.notify_all();
        Ok(response)
    }

    fn run_stop(
        &self,
        reservation: &Reservation,
        request: &WorkloadStopRequest,
    ) -> Result<WorkloadMutationResponse, BrokerFault> {
        let (group, previous_observation, current_revision) = {
            let state = self.state.lock().map_err(|_| BrokerFault::Unavailable)?;
            let record = state
                .records
                .get(&request.workload_id)
                .ok_or(BrokerFault::NotFound)?;
            if record.binding != reservation.binding
                || record.desired.revision != request.expected_workload_revision
            {
                return Err(BrokerFault::Conflict);
            }
            (
                record.process_group.clone(),
                record.observation,
                record.desired.revision,
            )
        };
        #[cfg(test)]
        let stop_gate = self.test_hooks.stop_gate.lock().unwrap().clone();
        #[cfg(test)]
        if let Some(gate) = stop_gate {
            gate.block();
        }
        let next_observation = if let Some(group) = &group {
            terminate_process_tree(group, std::time::Duration::from_secs(30))?;
            PersistedObservation::Stopped
        } else if previous_observation == PersistedObservation::Lost {
            PersistedObservation::Lost
        } else if previous_observation == PersistedObservation::Failed
            || previous_observation == PersistedObservation::Stopped
        {
            PersistedObservation::Stopped
        } else {
            return Err(BrokerFault::Uncertain);
        };

        let commit = if let Some(connection) = &self.journal {
            let path = self
                .journal_path
                .as_deref()
                .ok_or(BrokerFault::Unavailable)?;
            validate_workload_journal_path(path)?;
            let mut connection = connection.lock().map_err(|_| BrokerFault::Unavailable)?;
            commit_durable_stop(
                &mut connection,
                reservation,
                request,
                current_revision,
                next_observation,
            )?
        } else {
            commit_memory_stop(&self.state, reservation, request, next_observation)?
        };
        if let Some(keeper) = group.as_ref().and_then(|group| group._keeper.as_ref()) {
            // The durable stop transaction has cleared job_name and committed
            // its release outbox before this idempotent signal.
            keeper.release()?;
        }
        let retired_group = finalize_stop_record(
            &self.state,
            reservation,
            request,
            commit.clone(),
            next_observation,
        )?;
        self.changed.notify_all();
        drop(retired_group);
        #[cfg(debug_assertions)]
        if let Some(group) = group.filter(|group| group._window_objects.is_some()) {
            self.release_stopped_process_group(group);
        }
        Ok(commit.response.clone())
    }

    #[cfg(debug_assertions)]
    fn release_stopped_process_group(&self, group: Arc<ProcessGroup>) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while Arc::strong_count(&group) > 1 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        if Arc::strong_count(&group) > 1 {
            self.submit_trace(
                "stop:private-window-objects:release=deferred:process-group-referenced",
            );
            return;
        }
        let Ok(group) = Arc::try_unwrap(group) else {
            self.submit_trace("stop:private-window-objects:release=deferred:process-group-unwrap");
            return;
        };
        let window_objects = group._window_objects.clone();
        drop(group);
        let Some(window_objects) = window_objects else {
            return;
        };
        let Ok(window_objects) = Arc::try_unwrap(window_objects) else {
            self.submit_trace("stop:private-window-objects:release=deferred:object-referenced");
            return;
        };
        match window_objects.close_and_verify() {
            Ok((station, desktop)) => self.submit_trace(&format!(
                "stop:private-window-objects:release=passed:station={station}:desktop={desktop}:station_absent=true:desktop_absent=true"
            )),
            Err(error) => self.submit_trace(&format!(
                "stop:private-window-objects:release=failed:error={error}"
            )),
        }
    }
}

#[derive(Debug, Clone)]
enum SubmitCommit {
    Committed(WorkloadMutationResponse),
    Replay(WorkloadMutationResponse),
}

#[derive(Debug, Clone)]
struct StopCommit {
    response: WorkloadMutationResponse,
}

fn ensure_reservation_capacity(
    state: &State,
    new_record: bool,
    stopping_workload_id: Option<&str>,
    max_active_workloads: usize,
) -> Result<(), BrokerFault> {
    let receipt_count = state.replay.len() + state.reservations.len();
    let active_records = state
        .records
        .values()
        .filter(|record| record.desired.phase == WorkloadDesiredPhase::Running)
        .count()
        + state
            .reservations
            .values()
            .filter(|reservation| reservation.desired.is_some())
            .count();
    // Each pending Stop already consumes a receipt reservation, so its
    // workload must no longer consume a second reserved Stop slot.
    let pending_stops = state
        .reservations
        .values()
        .filter(|reservation| {
            reservation.desired.is_none()
                && state
                    .records
                    .get(&reservation.workload_id)
                    .is_some_and(|record| record.desired.phase == WorkloadDesiredPhase::Running)
        })
        .count();
    let active_after_pending_stops = active_records.saturating_sub(pending_stops);
    let active_after = if new_record {
        active_after_pending_stops + 1
    } else {
        let target_is_active = stopping_workload_id
            .and_then(|id| state.records.get(id))
            .is_some_and(|record| record.desired.phase == WorkloadDesiredPhase::Running);
        active_after_pending_stops.saturating_sub(usize::from(target_is_active))
    };
    let mut active_workload_ids = state
        .records
        .values()
        .filter(|record| record.desired.phase == WorkloadDesiredPhase::Running)
        .map(|record| record.desired.id.clone())
        .collect::<BTreeSet<_>>();
    active_workload_ids.extend(
        state
            .reservations
            .values()
            .filter(|reservation| reservation.desired.is_some())
            .map(|reservation| reservation.workload_id.clone()),
    );
    if new_record && active_workload_ids.len() >= max_active_workloads {
        return Err(BrokerFault::ResourceExhausted);
    }
    if (new_record && state.records.len() >= WORKLOAD_SQLITE_MAX_RECORDS as usize)
        || (new_record && receipt_count >= WORKLOAD_SQLITE_MAX_RECEIPTS as usize)
        || receipt_count + 1 + active_after > WORKLOAD_SQLITE_MAX_TOTAL_RECEIPTS as usize
    {
        return Err(BrokerFault::ResourceExhausted);
    }
    Ok(())
}

fn next_reservation_token(state: &mut State) -> Result<u64, BrokerFault> {
    state.next_reservation = state
        .next_reservation
        .checked_add(1)
        .ok_or(BrokerFault::Unavailable)?;
    Ok(state.next_reservation)
}

fn remove_reservation(state: &mut State, reservation: &Reservation) {
    let key = state
        .reservations
        .iter()
        .find_map(|(key, value)| (value.token == reservation.token).then(|| key.clone()));
    if let Some(key) = key {
        state.reservations.remove(&key);
        if state.reserved_workloads.get(&reservation.workload_id) == Some(&key) {
            state.reserved_workloads.remove(&reservation.workload_id);
        }
    }
}

fn commit_durable_submit(
    connection: &mut Connection,
    reservation: &Reservation,
    request: &WorkloadSubmitRequest,
    job_name: &str,
) -> Result<SubmitCommit, BrokerFault> {
    let tx = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_journal_sqlite_error)?;
    if let Some(replay) = read_replay(&tx, &reservation.key)? {
        return Ok(SubmitCommit::Replay(replay_result(
            &replay,
            reservation.request_hash,
        )?));
    }
    let store = read_store_revision(&tx)?;
    if store != request.expected_store_revision {
        return Err(BrokerFault::Conflict);
    }
    ensure_journal_capacity(&tx, true, None)?;
    let next = store
        .checked_add(1)
        .filter(|v| *v <= i64::MAX as u64)
        .ok_or(BrokerFault::Unavailable)?;
    let response = mutation_response(next, 1, false);
    validate_workload_job_name(job_name)?;
    tx.execute("INSERT INTO workload_records(workload_id,owner,app_instance,session_id,workload_revision,backend,artifact_digest,desired_phase,observation,failure,admission_reservation_id,job_name) VALUES(?1,?2,?3,?4,1,'native_process',?5,'running','active',NULL,NULL,?6)", params![request.workload_id,reservation.binding.owner,reservation.binding.app_instance,reservation.binding.session,request.artifact_digest,job_name]).map_err(map_journal_sqlite_error)?;
    tx.execute(
        "UPDATE workload_meta SET store_revision=?1 WHERE singleton=1",
        [next as i64],
    )
    .map_err(|_| BrokerFault::Uncertain)?;
    let preparing = tx
        .execute(
            "DELETE FROM workload_keeper_releases WHERE job_name=?1 AND state='preparing'",
            [job_name],
        )
        .map_err(|_| BrokerFault::Uncertain)?;
    if preparing != 1 {
        return Err(BrokerFault::Uncertain);
    }
    let key = reservation_key(reservation)?;
    insert_replay(&tx, &key, "submit", reservation.request_hash, &response)?;
    tx.commit().map_err(map_journal_sqlite_error)?;
    Ok(SubmitCommit::Committed(response))
}

fn reservation_key(reservation: &Reservation) -> Result<ReplayKey, BrokerFault> {
    Ok(reservation.key.clone())
}

fn commit_memory_submit(
    state: &Arc<Mutex<State>>,
    reservation: &Reservation,
    request: &WorkloadSubmitRequest,
) -> Result<SubmitCommit, BrokerFault> {
    let mut state = state.lock().map_err(|_| BrokerFault::Unavailable)?;
    if state
        .reservations
        .values()
        .all(|r| r.token != reservation.token)
    {
        return Err(BrokerFault::Uncertain);
    }
    if state.store_revision != request.expected_store_revision {
        return Err(BrokerFault::Conflict);
    }
    let store = state
        .store_revision
        .checked_add(1)
        .ok_or(BrokerFault::Unavailable)?;
    let response = mutation_response(store, 1, false);
    // Reserve the global revision at the commit point. A later publication
    // installs the record, but another mutation must not commit this revision.
    state.store_revision = store;
    Ok(SubmitCommit::Committed(response))
}

fn publish_submit_record(
    state: &Arc<Mutex<State>>,
    reservation: &Reservation,
    request: &WorkloadSubmitRequest,
    group: Arc<ProcessGroup>,
    response: &WorkloadMutationResponse,
) -> Result<(), BrokerFault> {
    let mut state = state.lock().map_err(|_| BrokerFault::Unavailable)?;
    if state
        .reservations
        .values()
        .all(|r| r.token != reservation.token)
    {
        return Err(BrokerFault::Uncertain);
    }
    if state.records.contains_key(&request.workload_id) {
        return Err(BrokerFault::Uncertain);
    }
    let desired = reservation.desired.clone().ok_or(BrokerFault::Uncertain)?;
    state.store_revision = state.store_revision.max(response.store_revision);
    state.records.insert(
        request.workload_id.clone(),
        Record {
            binding: reservation.binding.clone(),
            desired,
            process_group: Some(group),
            observation: PersistedObservation::Active,
            transient_phase: Some(WorkloadObservedPhase::Starting),
        },
    );
    state.replay.insert(
        reservation.key.clone(),
        ReplayReceipt {
            request_hash: reservation.request_hash,
            response: response.clone(),
        },
    );
    Ok(())
}

fn finalize_submit_record(
    state: &Arc<Mutex<State>>,
    reservation: &Reservation,
    observation: PersistedObservation,
    group: Option<Arc<ProcessGroup>>,
    response: &WorkloadMutationResponse,
) -> Result<(), BrokerFault> {
    let mut state = state.lock().map_err(|_| BrokerFault::Unavailable)?;
    let record = state
        .records
        .get_mut(&reservation.workload_id)
        .ok_or(BrokerFault::Uncertain)?;
    record.observation = observation;
    record.process_group = group;
    record.transient_phase = None;
    state.replay.insert(
        reservation.key.clone(),
        ReplayReceipt {
            request_hash: reservation.request_hash,
            response: response.clone(),
        },
    );
    remove_reservation(&mut state, reservation);
    Ok(())
}

fn commit_memory_stop(
    state: &Arc<Mutex<State>>,
    reservation: &Reservation,
    request: &WorkloadStopRequest,
    observation: PersistedObservation,
) -> Result<StopCommit, BrokerFault> {
    let mut state = state.lock().map_err(|_| BrokerFault::Unavailable)?;
    if state
        .reservations
        .values()
        .all(|r| r.token != reservation.token)
    {
        return Err(BrokerFault::Uncertain);
    }
    let revision = state
        .records
        .get(&request.workload_id)
        .ok_or(BrokerFault::NotFound)?
        .desired
        .revision
        .checked_add(1)
        .ok_or(BrokerFault::Unavailable)?;
    let store = state
        .store_revision
        .checked_add(1)
        .ok_or(BrokerFault::Unavailable)?;
    let response = mutation_response(store, revision, false);
    state.store_revision = store;
    let _ = observation;
    Ok(StopCommit { response })
}

#[cfg(debug_assertions)]
fn maybe_crash_after_keeper_release_pending(
    connection: &Connection,
    job_name: &str,
) -> Result<(), BrokerFault> {
    let database_path: String = connection
        .query_row("PRAGMA database_list", [], |row| row.get(2))
        .map_err(map_journal_sqlite_error)?;
    if database_path.is_empty() {
        return Ok(());
    }
    let database_path = PathBuf::from(database_path);
    let marker_path = database_path.with_extension("keeper-release-crash");
    let marker = match std::fs::read(&marker_path) {
        Ok(marker) => marker,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(BrokerFault::Unavailable),
    };
    if marker != b"crash-after-keeper-release-pending\n" {
        return Err(BrokerFault::Unavailable);
    }
    {
        use std::io::Write;
        let trace_path = database_path.with_extension("shutdown-trace");
        let mut trace = OpenOptions::new()
            .create(true)
            .append(true)
            .open(trace_path)
            .map_err(|_| BrokerFault::Unavailable)?;
        writeln!(trace, "shutdown:keeper-release:pending:name={job_name}")
            .and_then(|()| trace.sync_all())
            .map_err(|_| BrokerFault::Unavailable)?;
    }
    std::fs::remove_file(&marker_path).map_err(|_| BrokerFault::Unavailable)?;
    eprintln!("diagnostic crash cut=keeper-release-pending");
    std::process::abort();
}

#[cfg(debug_assertions)]
fn maybe_crash_after_keeper_release_signaled(
    connection: &Connection,
    job_name: &str,
    event_present: bool,
    keeper_process: Option<HANDLE>,
) -> Result<(), BrokerFault> {
    let database_path: String = connection
        .query_row("PRAGMA database_list", [], |row| row.get(2))
        .map_err(map_journal_sqlite_error)?;
    if database_path.is_empty() {
        return Ok(());
    }
    let database_path = PathBuf::from(database_path);
    let marker_path = database_path.with_extension("keeper-release-signaled-crash");
    let marker = match std::fs::read(&marker_path) {
        Ok(marker) => marker,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(BrokerFault::Unavailable),
    };
    if marker != b"crash-after-keeper-release-signaled\n" || !event_present {
        return Err(BrokerFault::Unavailable);
    }
    let keeper_process = keeper_process.ok_or(BrokerFault::Unavailable)?;
    match unsafe { WaitForSingleObject(keeper_process, 10_000) } {
        WAIT_OBJECT_0 => {}
        WAIT_TIMEOUT => return Err(BrokerFault::Unavailable),
        _ => return Err(last_error()),
    }
    let job_hash = Sha256::digest(job_name.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    {
        use std::io::Write;
        let trace_path = database_path.with_extension("shutdown-trace");
        let mut trace = OpenOptions::new()
            .create(true)
            .append(true)
            .open(trace_path)
            .map_err(|_| BrokerFault::Unavailable)?;
        writeln!(trace, "shutdown:keeper-release:pending:name={job_name}")
            .and_then(|()| {
                writeln!(
                    trace,
                    "shutdown:keeper-release:signaled:name_sha256={job_hash}:event=present:keeper_exited=true"
                )
            })
            .and_then(|()| trace.sync_all())
            .map_err(|_| BrokerFault::Unavailable)?;
    }
    std::fs::remove_file(&marker_path).map_err(|_| BrokerFault::Unavailable)?;
    eprintln!("diagnostic crash cut=keeper-release-signaled");
    std::process::abort();
}

#[cfg(not(debug_assertions))]
fn maybe_crash_after_keeper_release_pending(
    _connection: &Connection,
    _job_name: &str,
) -> Result<(), BrokerFault> {
    Ok(())
}

#[cfg(not(debug_assertions))]
fn maybe_crash_after_keeper_release_signaled(
    _connection: &Connection,
    _job_name: &str,
    _event_present: bool,
    _keeper_process: Option<HANDLE>,
) -> Result<(), BrokerFault> {
    Ok(())
}

fn commit_durable_stop(
    connection: &mut Connection,
    reservation: &Reservation,
    request: &WorkloadStopRequest,
    current_revision: u64,
    observation: PersistedObservation,
) -> Result<StopCommit, BrokerFault> {
    let tx = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_journal_sqlite_error)?;
    if let Some(replay) = read_replay(&tx, &reservation.key)? {
        return Ok(StopCommit {
            response: replay_result(&replay, reservation.request_hash)?,
        });
    }
    let (binding, revision, _, _) = read_record_revision(&tx, &request.workload_id)?;
    if binding != reservation.binding {
        return Err(BrokerFault::NotFound);
    }
    if revision != current_revision || revision != request.expected_workload_revision {
        return Err(BrokerFault::Conflict);
    }
    let store = read_store_revision(&tx)?;
    let next_store = store
        .checked_add(1)
        .filter(|v| *v <= i64::MAX as u64)
        .ok_or(BrokerFault::Unavailable)?;
    let next_revision = revision
        .checked_add(1)
        .filter(|v| *v <= i64::MAX as u64)
        .ok_or(BrokerFault::Unavailable)?;
    let job_name: Option<String> = tx
        .query_row(
            "SELECT job_name FROM workload_records WHERE workload_id=?1",
            [&request.workload_id],
            |row| row.get(0),
        )
        .map_err(map_journal_sqlite_error)?;
    ensure_journal_capacity(&tx, false, Some(&request.workload_id))?;
    let response = mutation_response(next_store, next_revision, false);
    if let Some(job_name) = job_name.as_deref() {
        enqueue_keeper_release(&tx, job_name)?;
    }
    tx.execute("UPDATE workload_records SET workload_revision=?1,desired_phase='stopped',observation=?2,failure=NULL,job_name=NULL WHERE workload_id=?3", params![next_revision as i64, observation.as_str(), request.workload_id]).map_err(|_| BrokerFault::Uncertain)?;
    tx.execute(
        "UPDATE workload_meta SET store_revision=?1 WHERE singleton=1",
        [next_store as i64],
    )
    .map_err(|_| BrokerFault::Uncertain)?;
    insert_replay(
        &tx,
        &reservation_key(reservation)?,
        "stop",
        reservation.request_hash,
        &response,
    )
    .map_err(|_| BrokerFault::Uncertain)?;
    tx.commit().map_err(|_| BrokerFault::Uncertain)?;
    drain_keeper_release_outbox(connection, None)?;
    Ok(StopCommit { response })
}

fn finalize_stop_record(
    state: &Arc<Mutex<State>>,
    reservation: &Reservation,
    request: &WorkloadStopRequest,
    commit: StopCommit,
    observation: PersistedObservation,
) -> Result<Option<Arc<ProcessGroup>>, BrokerFault> {
    let mut state = state.lock().map_err(|_| BrokerFault::Unavailable)?;
    state.store_revision = state.store_revision.max(commit.response.store_revision);
    let old = {
        let record = state
            .records
            .get_mut(&request.workload_id)
            .ok_or(BrokerFault::NotFound)?;
        record.desired.revision = commit.response.workload_revision;
        record.desired.phase = WorkloadDesiredPhase::Stopped;
        record.observation = observation;
        record.transient_phase = None;
        record.process_group.take()
    };
    state.replay.insert(
        reservation.key.clone(),
        ReplayReceipt {
            request_hash: reservation.request_hash,
            response: commit.response.clone(),
        },
    );
    remove_reservation(&mut state, reservation);
    Ok(old)
}

fn resume_thread(thread: Option<OwnedHandle>) -> bool {
    let Some(thread) = thread else { return false };
    let previous = unsafe { ResumeThread(thread.0) };
    previous == 1
}

fn observe_parts(
    observation: PersistedObservation,
    group: Option<&ProcessGroup>,
) -> Result<(WorkloadObservedPhase, Option<WorkloadFailureCode>), BrokerFault> {
    match observation {
        PersistedObservation::Lost => Ok((
            WorkloadObservedPhase::Lost,
            Some(WorkloadFailureCode::ProcessExited),
        )),
        PersistedObservation::Failed => Ok((
            WorkloadObservedPhase::Failed,
            Some(WorkloadFailureCode::StartFailed),
        )),
        PersistedObservation::Stopped => Ok((WorkloadObservedPhase::Stopped, None)),
        PersistedObservation::Active => {
            let group = group.ok_or(BrokerFault::Uncertain)?;
            if job_active_processes(group.job.0)? == 0 {
                Ok((
                    WorkloadObservedPhase::Lost,
                    Some(WorkloadFailureCode::ProcessExited),
                ))
            } else {
                Ok((WorkloadObservedPhase::Running, None))
            }
        }
    }
}

fn terminate_process_tree(
    group: &ProcessGroup,
    timeout: std::time::Duration,
) -> Result<(), BrokerFault> {
    terminate_process_tree_until(group, std::time::Instant::now() + timeout)
}

fn terminate_process_tree_until(
    group: &ProcessGroup,
    deadline: std::time::Instant,
) -> Result<(), BrokerFault> {
    if job_active_processes(group.job.0)? > 0 && unsafe { TerminateJobObject(group.job.0, 1) } == 0
    {
        return Err(last_error());
    }
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(BrokerFault::Uncertain);
        }
        let millis = remaining.as_millis().min(u32::MAX as u128) as u32;
        match unsafe { WaitForSingleObject(group.process.0, millis) } {
            WAIT_OBJECT_0 => {
                if std::time::Instant::now() > deadline {
                    return Err(BrokerFault::Uncertain);
                }
                return wait_for_job_empty_until(group.job.0, deadline);
            }
            WAIT_TIMEOUT => return Err(BrokerFault::Uncertain),
            _ => return Err(last_error()),
        }
    }
}

#[cfg(test)]
#[derive(Default)]
struct TestHooks {
    image_gate: Mutex<Option<Arc<TestGate>>>,
    submit_commit_gate: Mutex<Option<Arc<TestGate>>>,
    stop_gate: Mutex<Option<Arc<TestGate>>>,
    submit_reservation_wait_gate: Mutex<Option<Arc<TestGate>>>,
    stop_reservation_wait_gate: Mutex<Option<Arc<TestGate>>>,
    launch_count: std::sync::atomic::AtomicUsize,
    image_verification_attempts: std::sync::atomic::AtomicUsize,
    fail_after_submit_commit: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
#[derive(Default)]
struct TestGate {
    state: Mutex<(usize, bool)>,
    changed: Condvar,
}

#[cfg(test)]
impl TestGate {
    fn signal_entered(&self) {
        let mut state = self.state.lock().unwrap();
        state.0 += 1;
        self.changed.notify_all();
    }

    fn block(&self) {
        let mut state = self.state.lock().unwrap();
        state.0 += 1;
        self.changed.notify_all();
        while !state.1 {
            state = self.changed.wait(state).unwrap();
        }
    }

    fn wait_entered(&self, timeout: std::time::Duration) -> bool {
        self.wait_entered_count(1, timeout)
    }

    fn wait_entered_count(&self, count: usize, timeout: std::time::Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let mut state = self.state.lock().unwrap();
        while state.0 < count {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (next, result) = self.changed.wait_timeout(state, remaining).unwrap();
            state = next;
            if result.timed_out() && state.0 < count {
                return false;
            }
        }
        true
    }

    fn release(&self) {
        let mut state = self.state.lock().unwrap();
        state.1 = true;
        self.changed.notify_all();
    }
}

impl WindowsWorkloadLifecycleProviderFactory for WindowsWorkloadProcessManager {
    fn clone_box(&self) -> Box<dyn WindowsWorkloadLifecycleProviderFactory> {
        Box::new(self.clone())
    }

    fn get_provider_for_authorized_session(
        &self,
        _session: &super::AuthorizedWindowsSession,
    ) -> Box<dyn WorkloadGetProvider> {
        Box::new(self.clone())
    }

    fn submit_provider_for_authorized_session(
        &self,
        session: &super::AuthorizedWindowsSession,
    ) -> Box<dyn WorkloadSubmitProvider> {
        Box::new(self.scoped_to_authorized_session(session))
    }

    fn stop_provider_for_authorized_session(
        &self,
        _session: &super::AuthorizedWindowsSession,
    ) -> Box<dyn WorkloadStopProvider> {
        Box::new(self.clone())
    }

    fn shutdown(&self, deadline: std::time::Instant) -> Result<(), String> {
        WindowsWorkloadProcessManager::shutdown(self, deadline)
    }
}

fn open_workload_database(
    path: &Path,
    _database_path_lease: &SqliteDatabasePathLease,
    existed: bool,
) -> Result<Connection, BrokerFault> {
    let metadata = std::fs::metadata(path).map_err(|_| BrokerFault::Unavailable)?;
    if existed
        && (!metadata.is_file()
            || metadata.len() == 0
            || metadata.len() > WORKLOAD_SQLITE_MAX_BYTES)
    {
        return Err(BrokerFault::Unavailable);
    }
    let mut connection = Connection::open(path).map_err(map_journal_sqlite_error)?;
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
        migrate_workload_database(&mut connection)?;
    } else {
        let transaction = connection
            .unchecked_transaction()
            .map_err(map_journal_sqlite_error)?;
        transaction
            .execute_batch(&format!(
                "{}; {}; {}; {}; {}; INSERT INTO workload_meta(singleton,store_revision) VALUES(1,0); PRAGMA user_version={};",
                WORKLOAD_META_SCHEMA,
                WORKLOAD_RECORDS_SCHEMA,
                WORKLOAD_RECEIPTS_SCHEMA,
                WINDOW_OBJECT_ACE_OWNERSHIP_SCHEMA,
                WORKLOAD_KEEPER_RELEASES_SCHEMA,
                WORKLOAD_SQLITE_SCHEMA_VERSION
            ))
            .map_err(map_journal_sqlite_error)?;
        transaction.commit().map_err(map_journal_sqlite_error)?;
        validate_workload_database(&connection)?;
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

fn migrate_workload_database(connection: &mut Connection) -> Result<(), BrokerFault> {
    let user_version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(map_journal_sqlite_error)?;
    match user_version {
        WORKLOAD_SQLITE_SCHEMA_VERSION_V1 => {
            validate_workload_database_schema(
                connection,
                WORKLOAD_SQLITE_SCHEMA_VERSION_V1,
                &[
                    ("workload_meta", WORKLOAD_META_SCHEMA),
                    ("workload_records", WORKLOAD_RECORDS_SCHEMA_V3),
                    ("workload_receipts", WORKLOAD_RECEIPTS_SCHEMA),
                ],
            )?;
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_journal_sqlite_error)?;
            let locked_version: i64 = transaction
                .query_row("PRAGMA user_version", [], |row| row.get(0))
                .map_err(map_journal_sqlite_error)?;
            if locked_version != WORKLOAD_SQLITE_SCHEMA_VERSION_V1 {
                return Err(BrokerFault::Unavailable);
            }
            transaction
                .execute_batch(&format!(
                    "{}; PRAGMA user_version={};",
                    WINDOW_OBJECT_ACE_OWNERSHIP_V2_SCHEMA, WORKLOAD_SQLITE_SCHEMA_VERSION_V2
                ))
                .map_err(map_journal_sqlite_error)?;
            transaction.commit().map_err(map_journal_sqlite_error)?;
            migrate_workload_database(connection)
        }
        WORKLOAD_SQLITE_SCHEMA_VERSION_V2 => {
            validate_workload_database_schema(
                connection,
                WORKLOAD_SQLITE_SCHEMA_VERSION_V2,
                &[
                    ("workload_meta", WORKLOAD_META_SCHEMA),
                    ("workload_records", WORKLOAD_RECORDS_SCHEMA_V3),
                    ("workload_receipts", WORKLOAD_RECEIPTS_SCHEMA),
                    (
                        "window_object_ace_ownership",
                        WINDOW_OBJECT_ACE_OWNERSHIP_V2_SCHEMA,
                    ),
                ],
            )?;
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_journal_sqlite_error)?;
            let locked_version: i64 = transaction
                .query_row("PRAGMA user_version", [], |row| row.get(0))
                .map_err(map_journal_sqlite_error)?;
            if locked_version != WORKLOAD_SQLITE_SCHEMA_VERSION_V2 {
                return Err(BrokerFault::Unavailable);
            }
            transaction
                .execute_batch(&format!(
                    "ALTER TABLE window_object_ace_ownership RENAME TO window_object_ace_ownership_v2;\
                     {};\
                     INSERT INTO window_object_ace_ownership(object_kind,object_name,parent_station_name,identity_state,ace_type,ace_flags,access_mask,trustee_sid,owner_sid,group_sid,baseline_dacl_sha256,ownership_state) \
                       SELECT object_kind,object_name,CASE WHEN object_kind='window_station' THEN object_name ELSE '' END,CASE WHEN object_kind='window_station' THEN 'resolved' ELSE 'legacy_unresolved' END,ace_type,ace_flags,access_mask,trustee_sid,owner_sid,group_sid,baseline_dacl_sha256,ownership_state FROM window_object_ace_ownership_v2;\
                     DROP TABLE window_object_ace_ownership_v2;\
                     PRAGMA user_version={};",
                    WINDOW_OBJECT_ACE_OWNERSHIP_SCHEMA,
                    WORKLOAD_SQLITE_SCHEMA_VERSION_V3
                ))
                .map_err(map_journal_sqlite_error)?;
            transaction.commit().map_err(map_journal_sqlite_error)?;
            migrate_workload_database(connection)
        }
        WORKLOAD_SQLITE_SCHEMA_VERSION_V3 => {
            validate_workload_database_schema(
                connection,
                WORKLOAD_SQLITE_SCHEMA_VERSION_V3,
                &[
                    ("workload_meta", WORKLOAD_META_SCHEMA),
                    ("workload_records", WORKLOAD_RECORDS_SCHEMA_V3),
                    ("workload_receipts", WORKLOAD_RECEIPTS_SCHEMA),
                    (
                        "window_object_ace_ownership",
                        WINDOW_OBJECT_ACE_OWNERSHIP_SCHEMA,
                    ),
                ],
            )?;
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_journal_sqlite_error)?;
            let locked_version: i64 = transaction
                .query_row("PRAGMA user_version", [], |row| row.get(0))
                .map_err(map_journal_sqlite_error)?;
            if locked_version != WORKLOAD_SQLITE_SCHEMA_VERSION_V3 {
                return Err(BrokerFault::Unavailable);
            }
            transaction
                .execute_batch(&format!(
                    "ALTER TABLE workload_records ADD COLUMN job_name TEXT CHECK(job_name IS NULL OR (length(job_name)>0 AND length(job_name)<=255)); PRAGMA user_version={};",
                    WORKLOAD_SQLITE_SCHEMA_VERSION_V4
                ))
                .map_err(map_journal_sqlite_error)?;
            transaction.commit().map_err(map_journal_sqlite_error)?;
            migrate_workload_database(connection)
        }
        WORKLOAD_SQLITE_SCHEMA_VERSION_V4 => {
            validate_workload_database_schema(
                connection,
                WORKLOAD_SQLITE_SCHEMA_VERSION_V4,
                &[
                    ("workload_meta", WORKLOAD_META_SCHEMA),
                    ("workload_records", WORKLOAD_RECORDS_SCHEMA),
                    ("workload_receipts", WORKLOAD_RECEIPTS_SCHEMA),
                    (
                        "window_object_ace_ownership",
                        WINDOW_OBJECT_ACE_OWNERSHIP_SCHEMA,
                    ),
                ],
            )?;
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_journal_sqlite_error)?;
            let locked_version: i64 = transaction
                .query_row("PRAGMA user_version", [], |row| row.get(0))
                .map_err(map_journal_sqlite_error)?;
            if locked_version != WORKLOAD_SQLITE_SCHEMA_VERSION_V4 {
                return Err(BrokerFault::Unavailable);
            }
            transaction
                .execute_batch(&format!(
                    "{}; PRAGMA user_version={};",
                    WORKLOAD_KEEPER_RELEASES_SCHEMA, WORKLOAD_SQLITE_SCHEMA_VERSION
                ))
                .map_err(map_journal_sqlite_error)?;
            transaction.commit().map_err(map_journal_sqlite_error)?;
            validate_workload_database(connection)
        }
        WORKLOAD_SQLITE_SCHEMA_VERSION => validate_workload_database(connection),
        _ => Err(BrokerFault::Unavailable),
    }
}

fn validate_workload_database(connection: &Connection) -> Result<(), BrokerFault> {
    validate_workload_database_schema(
        connection,
        WORKLOAD_SQLITE_SCHEMA_VERSION,
        &[
            ("workload_meta", WORKLOAD_META_SCHEMA),
            ("workload_records", WORKLOAD_RECORDS_SCHEMA),
            ("workload_receipts", WORKLOAD_RECEIPTS_SCHEMA),
            ("workload_keeper_releases", WORKLOAD_KEEPER_RELEASES_SCHEMA),
            (
                "window_object_ace_ownership",
                WINDOW_OBJECT_ACE_OWNERSHIP_SCHEMA,
            ),
        ],
    )?;
    connection
        .prepare("SELECT object_kind,object_name,parent_station_name,identity_state,ace_type,ace_flags,access_mask,trustee_sid,owner_sid,group_sid,baseline_dacl_sha256,ownership_state FROM window_object_ace_ownership LIMIT 0")
        .map_err(|_| BrokerFault::Unavailable)?;
    Ok(())
}

fn validate_workload_database_schema(
    connection: &Connection,
    expected_version: i64,
    expected_tables: &[(&str, &str)],
) -> Result<(), BrokerFault> {
    let user_version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(map_journal_sqlite_error)?;
    if user_version != expected_version {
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
    if entries.len() != expected_tables.len()
        || expected_tables.iter().any(|(expected_name, expected_sql)| {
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
    if expected_version >= WORKLOAD_SQLITE_SCHEMA_VERSION {
        connection
            .prepare("SELECT job_name FROM workload_records LIMIT 0")
            .map_err(|_| BrokerFault::Unavailable)?;
    }
    connection
        .prepare("SELECT owner,app_instance,session_id,request_id,operation,request_hash,store_revision,workload_revision FROM workload_receipts LIMIT 0")
        .map_err(|_| BrokerFault::Unavailable)?;
    if expected_version >= WORKLOAD_SQLITE_SCHEMA_VERSION {
        connection
            .prepare("SELECT job_name FROM workload_keeper_releases LIMIT 0")
            .map_err(|_| BrokerFault::Unavailable)?;
    }
    Ok(())
}

fn normalize_sql(sql: &str) -> String {
    sql.chars()
        .filter(|character| !character.is_ascii_whitespace() && *character != ';')
        .flat_map(char::to_lowercase)
        .collect()
}

fn load_workload_state(
    connection: &mut Connection,
    persist_lost: bool,
) -> Result<State, BrokerFault> {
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
        || !(0..=WORKLOAD_SQLITE_MAX_TOTAL_RECEIPTS).contains(&receipt_count)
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
            process_group: None,
            observation,
            transient_phase: None,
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
    if state.replay.len() as i64 > WORKLOAD_SQLITE_MAX_TOTAL_RECEIPTS {
        return Err(BrokerFault::Unavailable);
    }
    // The rows above are fully parsed and cross-checked before we persist the
    // process-loss transition. Failure leaves the prior journal unchanged.
    if persist_lost {
        transaction
            .execute(
                "UPDATE workload_records SET observation='lost', failure=NULL WHERE desired_phase='running'",
                [],
            )
            .map_err(map_journal_sqlite_error)?;
    }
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
            session_log_limits: None,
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
    shutting_down: bool,
    store_revision: u64,
    records: BTreeMap<String, Record>,
    replay: BTreeMap<ReplayKey, ReplayReceipt>,
    reservations: BTreeMap<ReplayKey, Reservation>,
    reserved_workloads: BTreeMap<String, ReplayKey>,
    next_reservation: u64,
}

struct Record {
    binding: Binding,
    desired: WorkloadGetDesired,
    process_group: Option<Arc<ProcessGroup>>,
    observation: PersistedObservation,
    transient_phase: Option<WorkloadObservedPhase>,
}

struct GetSnapshot {
    desired: WorkloadGetDesired,
    observation: PersistedObservation,
    transient_phase: Option<WorkloadObservedPhase>,
    process_group: Option<Arc<ProcessGroup>>,
}

enum ReservationDecision {
    Replay(WorkloadMutationResponse),
    Acquired(Reservation),
}

#[derive(Clone)]
struct Reservation {
    token: u64,
    key: ReplayKey,
    request_hash: [u8; 32],
    workload_id: String,
    binding: Binding,
    phase: WorkloadObservedPhase,
    desired: Option<WorkloadGetDesired>,
    uncertain: bool,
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

struct JobKeeper {
    _process: OwnedHandle,
    release_event: OwnedHandle,
}

impl JobKeeper {
    fn release(&self) -> Result<(), BrokerFault> {
        if unsafe { SetEvent(self.release_event.0) } == 0 {
            return Err(last_error());
        }
        Ok(())
    }
}

struct PreparingJobIntent {
    journal: Arc<Mutex<Connection>>,
    job_name: String,
}

impl Drop for PreparingJobIntent {
    fn drop(&mut self) {
        let Ok(mut connection) = self.journal.lock() else {
            return;
        };
        let Ok(transaction) = connection.transaction_with_behavior(TransactionBehavior::Immediate)
        else {
            return;
        };
        let _ = transaction.execute(
            "UPDATE workload_keeper_releases SET state='release_pending' WHERE job_name=?1 AND state='preparing'",
            [&self.job_name],
        );
        if transaction.commit().is_ok() {
            let _ = drain_keeper_release_outbox(&mut connection, None);
        }
    }
}

struct PendingJobKeeper {
    job: HANDLE,
    keeper: Option<JobKeeper>,
}

impl PendingJobKeeper {
    fn new(job: HANDLE, keeper: Option<JobKeeper>) -> Self {
        Self { job, keeper }
    }

    fn take(&mut self) -> Option<JobKeeper> {
        let keeper = self.keeper.take();
        self.job = null_mut();
        keeper
    }
}

impl Drop for PendingJobKeeper {
    fn drop(&mut self) {
        if self.job.is_null() || self.keeper.is_none() {
            return;
        }
        let active = job_active_processes(self.job).unwrap_or(1);
        if active != 0 {
            let _ = unsafe { TerminateJobObject(self.job, 1) };
            let _ = wait_for_job_empty_until(
                self.job,
                std::time::Instant::now() + std::time::Duration::from_secs(10),
            );
        }
        if matches!(job_active_processes(self.job), Ok(0)) {
            if let Some(keeper) = self.keeper.as_ref() {
                let _ = keeper.release();
            }
        }
    }
}

struct ProcessGroup {
    process: OwnedHandle,
    job: OwnedHandle,
    job_name: String,
    _keeper: Option<JobKeeper>,
    _preparing_intent: Option<PreparingJobIntent>,
    _window_objects: Option<Arc<PrivateWindowObjects>>,
}

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        best_effort_terminate_dropped_job(self.job.0, self.process.0);
        if self._preparing_intent.is_none() && matches!(job_active_processes(self.job.0), Ok(0)) {
            if let Some(keeper) = self._keeper.as_ref() {
                let _ = keeper.release();
            }
        }
    }
}

struct StagedChild {
    process: Option<OwnedHandle>,
    thread: Option<OwnedHandle>,
    job: Option<OwnedHandle>,
    job_name: String,
    keeper: Option<JobKeeper>,
    preparing_intent: Option<PreparingJobIntent>,
    window_objects: Option<Arc<PrivateWindowObjects>>,
}

impl Drop for StagedChild {
    fn drop(&mut self) {
        if let (Some(job), Some(process)) = (self.job.as_ref(), self.process.as_ref()) {
            best_effort_terminate_dropped_job(job.0, process.0);
            if matches!(job_active_processes(job.0), Ok(0)) {
                if let Some(keeper) = self.keeper.as_ref() {
                    let _ = keeper.release();
                }
            }
        }
    }
}

impl StagedChild {
    fn into_process_group(mut self) -> (Arc<ProcessGroup>, Option<OwnedHandle>) {
        let group = Arc::new(ProcessGroup {
            process: self.process.take().unwrap(),
            job: self.job.take().unwrap(),
            job_name: self.job_name.clone(),
            _keeper: self.keeper.take(),
            _preparing_intent: self.preparing_intent.take(),
            _window_objects: self.window_objects.take(),
        });
        (group, self.thread.take())
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn best_effort_terminate_dropped_job(job: HANDLE, process: HANDLE) {
    let active = job_active_processes(job)
        .map(|count| count != 0)
        .unwrap_or(true);
    if !active {
        return;
    }

    if unsafe { TerminateJobObject(job, 1) } == 0 && !process.is_null() {
        let _ = unsafe { TerminateProcess(process, 1) };
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    if !process.is_null() {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        let timeout = u32::try_from(remaining.as_millis()).unwrap_or(u32::MAX);
        let _ = unsafe { WaitForSingleObject(process, timeout) };
    }
    let _ = wait_for_job_empty_until(job, deadline);
}

// Windows HANDLE values are process-global kernel object handles and are safe
// to move between threads as long as ownership remains unique.
unsafe impl Send for OwnedHandle {}
// HANDLE APIs used here are thread-safe. Arc ownership ensures CloseHandle
// cannot race a query or termination call through another snapshot.
unsafe impl Sync for OwnedHandle {}

impl WorkloadGetProvider for WindowsWorkloadProcessManager {
    fn get(
        &mut self,
        session: &AppSessionContext,
        workload_id: &str,
    ) -> Result<WorkloadGetResponse, BrokerFault> {
        self.get_trace("get:start");
        let binding = match Binding::try_from(session) {
            Ok(binding) => binding,
            Err(error) => {
                self.get_trace(&format!("get:binding:error:{error:?}"));
                return Err(error);
            }
        };
        let state = match self.state.lock() {
            Ok(state) => state,
            Err(_) => {
                self.get_trace("get:state-lock:error");
                return Err(BrokerFault::Unavailable);
            }
        };
        if state.shutting_down {
            self.get_trace("get:shutdown-gate:closed");
            return Err(BrokerFault::Unavailable);
        }
        self.get_trace("get:state-lock:ready");
        let store_revision = state.store_revision;
        let snapshot = if let Some(record) = state.records.get(workload_id) {
            if record.binding != binding {
                self.get_trace("get:record:binding-denied");
                return Err(BrokerFault::NotFound);
            }
            self.get_trace("get:record:found");
            GetSnapshot {
                desired: record.desired.clone(),
                observation: record.observation,
                transient_phase: record.transient_phase,
                process_group: record.process_group.clone(),
            }
        } else if let Some(key) = state.reserved_workloads.get(workload_id) {
            let reservation = match state.reservations.get(key) {
                Some(reservation) => reservation,
                None => {
                    self.get_trace("get:reservation:missing");
                    return Err(BrokerFault::Uncertain);
                }
            };
            if reservation.binding != binding {
                self.get_trace("get:reservation:binding-denied");
                return Err(BrokerFault::NotFound);
            }
            let desired = match reservation.desired.clone() {
                Some(desired) => desired,
                None => {
                    self.get_trace("get:reservation:desired-missing");
                    return Err(BrokerFault::NotFound);
                }
            };
            self.get_trace("get:reservation:found");
            GetSnapshot {
                desired,
                observation: PersistedObservation::Active,
                transient_phase: Some(reservation.phase),
                process_group: None,
            }
        } else {
            self.get_trace("get:record:missing");
            return Err(BrokerFault::NotFound);
        };
        drop(state);
        self.get_trace("get:snapshot:ready");
        let (phase, failure) = if let Some(phase) = snapshot.transient_phase {
            (phase, None)
        } else {
            match observe_parts(snapshot.observation, snapshot.process_group.as_deref()) {
                Ok(observation) => observation,
                Err(error) => {
                    self.get_trace(&format!("get:observation:error:{error:?}"));
                    return Err(error);
                }
            }
        };
        self.get_trace(&format!(
            "get:observation:phase={phase:?}:failure={failure:?}"
        ));
        #[cfg(debug_assertions)]
        if failure == Some(WorkloadFailureCode::ProcessExited) {
            if let Some(process_group) = snapshot.process_group.as_deref() {
                let mut exit_code = 0;
                let queried =
                    unsafe { GetExitCodeProcess(process_group.process.0, &mut exit_code) } != 0;
                if queried {
                    self.get_trace(&format!("get:process-exit:code={exit_code:#010x}"));
                } else {
                    self.get_trace(&format!("get:process-exit:query-error={}", unsafe {
                        GetLastError()
                    }));
                }
            }
        }
        let applied_revision = (phase == WorkloadObservedPhase::Running
            && snapshot.desired.phase == WorkloadDesiredPhase::Running)
            .then_some(snapshot.desired.revision);
        let response = WorkloadGetResponse {
            store_revision,
            desired: snapshot.desired,
            observed: WorkloadGetObserved {
                phase,
                applied_revision,
                failure,
            },
        };
        self.get_trace("get:ready");
        Ok(response)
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
        let reservation = match self.reserve_submit(binding, key, hash, request)? {
            ReservationDecision::Replay(response) => return Ok(response),
            ReservationDecision::Acquired(reservation) => reservation,
        };
        match self.run_submit(&reservation, request) {
            Ok(response) => Ok(response),
            Err(error) => {
                if error == BrokerFault::Uncertain {
                    if let Ok(mut state) = self.state.lock() {
                        if let Some(in_flight) = state.reservations.get_mut(&reservation.key) {
                            in_flight.uncertain = true;
                        }
                    }
                    self.changed.notify_all();
                } else {
                    self.release_reservation(&reservation, false);
                }
                Err(error)
            }
        }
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
        let reservation = match self.reserve_stop(binding, key, hash, request)? {
            ReservationDecision::Replay(response) => return Ok(response),
            ReservationDecision::Acquired(reservation) => reservation,
        };
        match self.run_stop(&reservation, request) {
            Ok(response) => Ok(response),
            Err(error) => {
                // Keep Stopping visible after any uncertain effect or journal
                // result. A retry can inspect the same job and finish the CAS.
                self.release_reservation(&reservation, true);
                Err(error)
            }
        }
    }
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

fn ensure_journal_capacity(
    connection: &Connection,
    new_record: bool,
    stopping_workload_id: Option<&str>,
) -> Result<(), BrokerFault> {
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
    let active_count: i64 = connection
        .query_row(
            "SELECT count(*) FROM workload_records WHERE desired_phase='running'",
            [],
            |row| row.get(0),
        )
        .map_err(map_journal_sqlite_error)?;
    let active_after = if new_record {
        active_count + 1
    } else {
        let target_is_active = stopping_workload_id
            .map(|workload_id| {
                connection
                    .query_row(
                        "SELECT desired_phase='running' FROM workload_records WHERE workload_id=?1",
                        [workload_id],
                        |row| row.get::<_, bool>(0),
                    )
                    .map_err(map_journal_sqlite_error)
            })
            .transpose()?
            .unwrap_or(false);
        active_count - i64::from(target_is_active)
    };
    if (new_record && record_count >= WORKLOAD_SQLITE_MAX_RECORDS)
        || (new_record && receipt_count >= WORKLOAD_SQLITE_MAX_RECEIPTS)
        || receipt_count + 1 + active_after > WORKLOAD_SQLITE_MAX_TOTAL_RECEIPTS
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

#[cfg(test)]
fn wait_for_job_empty(job: HANDLE, timeout: std::time::Duration) -> Result<(), BrokerFault> {
    wait_for_job_empty_until(job, std::time::Instant::now() + timeout)
}

fn wait_for_job_empty_until(job: HANDLE, deadline: std::time::Instant) -> Result<(), BrokerFault> {
    loop {
        if std::time::Instant::now() >= deadline {
            return Err(BrokerFault::Uncertain);
        }
        let active = job_active_processes(job)?;
        if std::time::Instant::now() > deadline {
            return Err(BrokerFault::Uncertain);
        }
        if active == 0 {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn apply_and_verify_job_resource_limits(
    job: HANDLE,
    policy: WindowsJobResourceLimits,
) -> Result<(), BrokerFault> {
    apply_job_memory_and_process_limits(job, policy)?;

    let cpu = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
        ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
        Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 {
            CpuRate: policy.cpu_rate_basis_points,
        },
    };
    if unsafe {
        SetInformationJobObject(
            job,
            JobObjectCpuRateControlInformation,
            &cpu as *const _ as *const _,
            size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
        )
    } == 0
    {
        return Err(last_error());
    }

    let effective = query_job_resource_limits(job)?;
    if effective != policy {
        return Err(BrokerFault::Unavailable);
    }
    Ok(())
}

fn apply_job_memory_and_process_limits(
    job: HANDLE,
    policy: WindowsJobResourceLimits,
) -> Result<(), BrokerFault> {
    policy.validate()?;

    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_JOB_MEMORY
        | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    limits.BasicLimitInformation.ActiveProcessLimit = policy.active_process_limit;
    limits.JobMemoryLimit =
        usize::try_from(policy.job_memory_limit_bytes).map_err(|_| BrokerFault::Unavailable)?;
    if unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &limits as *const _ as *const _,
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    } == 0
    {
        return Err(last_error());
    }
    Ok(())
}

#[cfg(test)]
fn apply_and_verify_wine_fixture_job_limits(
    _job: HANDLE,
    policy: WindowsJobResourceLimits,
) -> Result<(), BrokerFault> {
    // Wine accepts Job Object writes but reports an empty effective policy.
    // Lifecycle fixture runs must not imply hard-limit evidence; native and
    // production Windows paths still require strict readback.
    policy.validate()
}

fn query_job_resource_limits(job: HANDLE) -> Result<WindowsJobResourceLimits, BrokerFault> {
    let mut effective: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    if unsafe {
        QueryInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &mut effective as *mut _ as *mut _,
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            null_mut(),
        )
    } == 0
    {
        return Err(last_error());
    }
    let expected_limit_flags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_JOB_MEMORY
        | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let allowed_limit_flags = expected_limit_flags | JOB_OBJECT_LIMIT_CPU_RATE_CONTROL;
    if effective.BasicLimitInformation.LimitFlags & expected_limit_flags != expected_limit_flags
        || effective.BasicLimitInformation.LimitFlags & !allowed_limit_flags != 0
        || effective.BasicLimitInformation.ActiveProcessLimit == 0
        || effective.JobMemoryLimit == 0
    {
        return Err(BrokerFault::Unavailable);
    }

    let mut effective_cpu: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION = unsafe { zeroed() };
    if unsafe {
        QueryInformationJobObject(
            job,
            JobObjectCpuRateControlInformation,
            &mut effective_cpu as *mut _ as *mut _,
            size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
            null_mut(),
        )
    } == 0
    {
        return Err(last_error());
    }
    let cpu_rate = unsafe { effective_cpu.Anonymous.CpuRate };
    if effective_cpu.ControlFlags
        != (JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP)
        || !(1..=10_000).contains(&cpu_rate)
    {
        return Err(BrokerFault::Unavailable);
    }
    Ok(WindowsJobResourceLimits {
        cpu_rate_basis_points: cpu_rate,
        job_memory_limit_bytes: effective.JobMemoryLimit as u64,
        active_process_limit: effective.BasicLimitInformation.ActiveProcessLimit,
    })
}

fn keeper_release_event_name(job_name: &str) -> String {
    let digest = Sha256::digest(job_name.as_bytes());
    let suffix = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("Local\\OzmaOS-Workload-Keeper-Release-{suffix}")
}

fn create_keeper_release_event(
    root: &TrustedLaunchRoot,
    job_name: &str,
    observe: &mut impl FnMut(&str),
) -> Result<(String, OwnedHandle), BrokerFault> {
    let workload_token = root.workload_token.as_ref().ok_or(BrokerFault::Denied)?;
    let service_sid = current_user_sid_string().map_err(|error| {
        observe(&format!("keeper:release-event:service-sid:error:{error:?}"));
        error
    })?;
    let keeper_sid = workload_token.keeper_sid.to_string();
    let event_modify_and_wait = EVENT_MODIFY_STATE | JOB_OBJECT_SYNCHRONIZE_ACCESS;
    let sddl = format!(
        "O:{service_sid}G:{service_sid}D:P(A;;0x001f0003;;;SY)(A;;0x{event_modify_and_wait:08x};;;{service_sid})(A;;0x{JOB_OBJECT_SYNCHRONIZE_ACCESS:08x};;;{keeper_sid})"
    );
    let wide_sddl = sddl.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    let mut descriptor = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
        || descriptor.is_null()
    {
        let error = unsafe { GetLastError() };
        observe(&format!("keeper:release-event:sddl:error:win32={error}"));
        return Err(map_win32_error(error));
    }
    let descriptor = LocalSecurityDescriptor(descriptor);
    let event_name = keeper_release_event_name(job_name);
    let wide_name = event_name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    let mut attributes: SECURITY_ATTRIBUTES = unsafe { zeroed() };
    attributes.nLength = size_of::<SECURITY_ATTRIBUTES>() as u32;
    attributes.bInheritHandle = 0;
    attributes.lpSecurityDescriptor = descriptor.0;
    unsafe { SetLastError(0) };
    let event = unsafe { CreateEventW(&attributes, 1, 0, wide_name.as_ptr()) };
    if event.is_null() {
        let error = unsafe { GetLastError() };
        observe(&format!("keeper:release-event:create:error:win32={error}"));
        return Err(map_win32_error(error));
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe { CloseHandle(event) };
        observe("keeper:release-event:create:error=name-collision");
        return Err(BrokerFault::Denied);
    }
    let event = OwnedHandle(event);
    let absolute = absolute_security_descriptor(descriptor.0, "job keeper release event").map_err(
        |error| {
            observe(&format!("keeper:release-event:descriptor:error:{error:?}"));
            error
        },
    )?;
    let mapping = GENERIC_MAPPING {
        GenericRead: 0x0010_0000,
        GenericWrite: EVENT_MODIFY_STATE,
        GenericExecute: 0x0010_0000,
        GenericAll: 0x001f_0003,
    };
    let keeper_access = duplicate_token_for_access_check(
        root.job_keeper_token()
            .map_err(|error| {
                observe(&format!(
                    "keeper:release-event:keeper-token:error:{error:?}"
                ));
                error
            })?
            .token
            .0,
    )
    .map_err(|error| {
        observe(&format!(
            "keeper:release-event:duplicate-token:error:{error:?}"
        ));
        error
    })?;
    check_access_granted(
        absolute.descriptor(),
        keeper_access.0,
        &mapping,
        JOB_OBJECT_SYNCHRONIZE_ACCESS,
        "job keeper release event wait access",
    )
    .map_err(|error| {
        observe(&format!("keeper:release-event:wait-access:error:{error:?}"));
        error
    })?;
    check_access_denied(
        absolute.descriptor(),
        keeper_access.0,
        &mapping,
        EVENT_MODIFY_STATE,
        "job keeper release event modify access",
    )
    .map_err(|error| {
        observe(&format!(
            "keeper:release-event:modify-access:error:{error:?}"
        ));
        error
    })?;
    observe("keeper:release-event:ready");
    Ok((event_name, event))
}

fn signal_named_keeper_release(job_name: &str) -> Result<bool, BrokerFault> {
    let event_name = keeper_release_event_name(job_name);
    let wide = event_name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    let event = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, wide.as_ptr()) };
    if event.is_null() {
        let error = unsafe { GetLastError() };
        if error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND {
            // Older records may predate keepers; absence of the event means
            // there is no helper process retaining this object.
            return Ok(false);
        }
        return Err(map_win32_error(error));
    }
    let event = OwnedHandle(event);
    if unsafe { SetEvent(event.0) } == 0 {
        return Err(last_error());
    }
    Ok(true)
}

fn duplicate_inheritable_handle(
    source: HANDLE,
    desired_access: u32,
) -> Result<OwnedHandle, BrokerFault> {
    let mut duplicate = null_mut();
    if unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            source,
            GetCurrentProcess(),
            &mut duplicate,
            desired_access,
            1,
            0,
        )
    } == 0
        || duplicate.is_null()
    {
        return Err(last_error());
    }
    Ok(OwnedHandle(duplicate))
}

fn job_keeper_process_creation_flags() -> u32 {
    // The child must run immediately: a service crash after process creation
    // must not leave an inherited job handle in a permanently suspended helper.
    EXTENDED_STARTUPINFO_PRESENT
}

struct ProcThreadAttributeList(*mut core::ffi::c_void);

impl Drop for ProcThreadAttributeList {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { DeleteProcThreadAttributeList(self.0) };
        }
    }
}

fn start_restricted_job_keeper(
    root: &TrustedLaunchRoot,
    job_name: &str,
    job: HANDLE,
    observe: &mut impl FnMut(&str),
) -> Result<JobKeeper, BrokerFault> {
    observe("keeper:token:start");
    let keeper_token = root.job_keeper_token().map_err(|error| {
        observe(&format!("keeper:token:error:{error:?}"));
        error
    })?;
    observe("keeper:token:ready");
    let (_release_name, release_event) = create_keeper_release_event(root, job_name, observe)
        .map_err(|error| {
            observe(&format!("keeper:release-event:error:{error:?}"));
            error
        })?;
    let ready_event = unsafe { CreateEventW(null(), 1, 0, null()) };
    if ready_event.is_null() {
        let error = unsafe { GetLastError() };
        observe(&format!("keeper:ready-event:error:win32={error}"));
        return Err(map_win32_error(error));
    }
    let ready_event = OwnedHandle(ready_event);
    observe("keeper:handle-duplication:start");
    let job_inheritable = duplicate_inheritable_handle(job, JOB_OBJECT_SYNCHRONIZE_ACCESS)
        .map_err(|error| {
            observe(&format!("keeper:job-handle-duplicate:error:{error:?}"));
            error
        })?;
    let release_inheritable =
        duplicate_inheritable_handle(release_event.0, JOB_OBJECT_SYNCHRONIZE_ACCESS).map_err(
            |error| {
                observe(&format!("keeper:release-handle-duplicate:error:{error:?}"));
                error
            },
        )?;
    let ready_inheritable = duplicate_inheritable_handle(ready_event.0, EVENT_MODIFY_STATE)
        .map_err(|error| {
            observe(&format!("keeper:ready-handle-duplicate:error:{error:?}"));
            error
        })?;
    observe("keeper:handle-duplication:ready:job=sync,release=sync,ready=modify");
    let handles = [
        job_inheritable.0,
        release_inheritable.0,
        ready_inheritable.0,
    ];

    let mut attribute_bytes = 0usize;
    unsafe { SetLastError(0) };
    let initialized =
        unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut attribute_bytes) };
    if initialized != 0 || attribute_bytes == 0 {
        observe(&format!(
            "keeper:attributes:size:error:success={}:bytes={attribute_bytes}:win32={}",
            initialized != 0,
            unsafe { GetLastError() }
        ));
        return Err(BrokerFault::Unavailable);
    }
    let mut storage = vec![0usize; attribute_bytes.div_ceil(size_of::<usize>())];
    let list_ptr = storage.as_mut_ptr().cast::<core::ffi::c_void>();
    if unsafe { InitializeProcThreadAttributeList(list_ptr, 1, 0, &mut attribute_bytes) } == 0 {
        let error = unsafe { GetLastError() };
        observe(&format!("keeper:attributes:init:error:win32={error}"));
        return Err(map_win32_error(error));
    }
    let attributes = ProcThreadAttributeList(list_ptr);
    if unsafe {
        UpdateProcThreadAttribute(
            attributes.0,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            handles.as_ptr().cast(),
            std::mem::size_of_val(&handles),
            null_mut(),
            null(),
        )
    } == 0
    {
        let error = unsafe { GetLastError() };
        observe(&format!(
            "keeper:attributes:handle-list:error:win32={error}"
        ));
        return Err(map_win32_error(error));
    }
    observe("keeper:attributes:handle-list:ready:count=3");

    let service_executable = std::env::current_exe().map_err(|error| {
        observe(&format!(
            "keeper:executable:error:os={:?}",
            error.raw_os_error()
        ));
        BrokerFault::Unavailable
    })?;
    let executable = service_executable.with_file_name(format!(
        "ozmaos-windows-job-keeper{}",
        std::env::consts::EXE_SUFFIX
    ));
    if let Err(error) = std::fs::metadata(&executable) {
        observe(&format!(
            "keeper:executable:error:os={:?}",
            error.raw_os_error()
        ));
        return Err(BrokerFault::Unavailable);
    }
    let args = [
        OsString::from((job_inheritable.0 as usize).to_string()),
        OsString::from((release_inheritable.0 as usize).to_string()),
        OsString::from((ready_inheritable.0 as usize).to_string()),
    ];
    let mut command = make_command_line(&executable, &args);
    let mut startup: STARTUPINFOEXW = unsafe { zeroed() };
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.lpAttributeList = attributes.0;
    let mut information: PROCESS_INFORMATION = unsafe { zeroed() };
    observe("keeper:create-process:start");
    if unsafe {
        CreateProcessAsUserW(
            keeper_token.token.0,
            executable
                .as_os_str()
                .encode_wide()
                .chain(Some(0))
                .collect::<Vec<_>>()
                .as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            1,
            job_keeper_process_creation_flags(),
            null(),
            null(),
            &startup.StartupInfo as *const STARTUPINFOW,
            &mut information,
        )
    } == 0
    {
        let error = unsafe { GetLastError() };
        observe(&format!("keeper:create-process:error:win32={error}"));
        return Err(map_win32_error(error));
    }
    observe("keeper:create-process:ready");
    let process = OwnedHandle(information.hProcess);
    let _thread = OwnedHandle(information.hThread);
    observe("keeper:token-readback:start");
    let mut helper_token = null_mut();
    if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut helper_token) } == 0
        || helper_token.is_null()
    {
        let error = unsafe { GetLastError() };
        observe(&format!("keeper:token-readback:error:win32={error}"));
        unsafe {
            TerminateProcess(process.0, 1);
            WaitForSingleObject(process.0, 10_000);
        }
        return Err(map_win32_error(error));
    }
    observe("keeper:token-readback:ready");
    let helper_token = OwnedHandle(helper_token);
    let expected_keeper_sid = &root
        .workload_token
        .as_ref()
        .ok_or_else(|| {
            observe("keeper:expected-sid:error=workload-token-missing");
            BrokerFault::Denied
        })?
        .keeper_sid;
    let has_expected_sid = match has_expected_keeper_sid(helper_token.0, expected_keeper_sid) {
        Ok(has_sid) => has_sid,
        Err(error) => {
            observe(&format!("keeper:restricted-sids:error:{error:?}"));
            unsafe {
                TerminateProcess(process.0, 1);
                WaitForSingleObject(process.0, 10_000);
            }
            return Err(error);
        }
    };
    let helper_is_restricted = unsafe { IsTokenRestricted(helper_token.0) } != 0;
    if !helper_is_restricted || !has_expected_sid {
        observe(&format!(
            "keeper:token-policy:error:restricted={helper_is_restricted}:expected-sid={has_expected_sid}"
        ));
        unsafe {
            TerminateProcess(process.0, 1);
            WaitForSingleObject(process.0, 10_000);
        }
        return Err(BrokerFault::Denied);
    }
    let ready_wait = unsafe { WaitForSingleObject(ready_event.0, 10_000) };
    if ready_wait != WAIT_OBJECT_0 {
        let error = unsafe { GetLastError() };
        let helper_wait = unsafe { WaitForSingleObject(process.0, 0) };
        if helper_wait == WAIT_OBJECT_0 {
            let mut exit_code = 0;
            let exit_query = unsafe { GetExitCodeProcess(process.0, &mut exit_code) } != 0;
            observe(&format!(
                "keeper:readiness:helper-exited:exit-query={exit_query}:exit-code={exit_code}"
            ));
        } else {
            observe(&format!(
                "keeper:readiness:helper-state:wait={helper_wait}:win32={}",
                unsafe { GetLastError() }
            ));
        }
        observe(&format!(
            "keeper:readiness:error:wait={ready_wait}:win32={error}"
        ));
        unsafe {
            TerminateProcess(process.0, 1);
            WaitForSingleObject(process.0, 10_000);
        }
        return Err(BrokerFault::Unavailable);
    }
    observe("keeper:readiness:ready");
    let process_wait = unsafe { WaitForSingleObject(process.0, 0) };
    if process_wait != WAIT_TIMEOUT {
        let error = unsafe { GetLastError() };
        observe(&format!(
            "keeper:process-state:error:wait={process_wait}:win32={error}"
        ));
        unsafe {
            TerminateProcess(process.0, 1);
            WaitForSingleObject(process.0, 10_000);
        }
        return Err(BrokerFault::Unavailable);
    }
    observe("keeper:process-state:running");
    Ok(JobKeeper {
        _process: process,
        release_event,
    })
}

fn create_contained_suspended(
    launch: &NativeProcessLaunch,
    root: &TrustedLaunchRoot,
    workload_journal_path: Option<&Path>,
    workload_journal: Option<&Arc<Mutex<Connection>>>,
    current_ace_ownership: &Arc<Mutex<CurrentManagerAceOwnership>>,
    #[cfg(debug_assertions)] boundary_probe: Option<&CandidateBoundaryProbeContext>,
    observe: &mut impl FnMut(&str),
) -> Result<StagedChild, BrokerFault> {
    #[cfg(not(debug_assertions))]
    let _ = workload_journal_path;
    observe("resource-policy:validate");
    if let Err(error) = launch.resource_limits.validate() {
        observe(&format!("resource-policy:error:{error:?}"));
        return Err(error);
    }
    observe("resource-policy:valid");
    // Window-station selection is process-wide. Serialize restricted launches
    // while they inspect or create station/desktop objects, including the
    // private-station experiment's temporary process-station switch.
    let _window_station_guard: Option<ProcessWindowStationGuard> = if root.workload_token.is_some()
    {
        Some(lock_process_window_station().map_err(|_| BrokerFault::Unavailable)?)
    } else {
        None
    };
    let mut job_attributes: SECURITY_ATTRIBUTES = unsafe { zeroed() };
    job_attributes.nLength = size_of::<SECURITY_ATTRIBUTES>() as u32;
    job_attributes.bInheritHandle = 0;
    let job_name = new_workload_job_name()?;
    let preparing_intent = if let Some(journal) = workload_journal {
        insert_keeper_preparing_intent(journal, &job_name)?;
        Some(PreparingJobIntent {
            journal: journal.clone(),
            job_name: job_name.clone(),
        })
    } else {
        None
    };
    let job_name_wide = job_name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    let job_security = workload_job_security_descriptor(root)?;
    job_attributes.lpSecurityDescriptor = job_security.0;
    observe("job:create:start");
    unsafe { SetLastError(0) };
    let job_handle = unsafe { CreateJobObjectW(&job_attributes, job_name_wide.as_ptr()) };
    if job_handle.is_null() {
        let error = unsafe { GetLastError() };
        observe(&format!("job:create:error:win32={error}"));
        return Err(map_win32_error(error));
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe { CloseHandle(job_handle) };
        observe("job:create:error:name-collision");
        return Err(BrokerFault::Denied);
    }
    observe(&format!("job:create:ready:name={job_name}:hex_safe=true"));
    observe(&format!("job:name={job_name}:hex_safe=true"));
    let job = OwnedHandle(job_handle);
    if root.workload_token.is_some() {
        let access_denied = verify_restricted_token_cannot_open_job(&job_name, root)?;
        observe(&format!(
            "job:restricted-token-open:denied:name={job_name}:win32={access_denied}"
        ));
    } else {
        observe(&format!(
            "job:restricted-token-open:denied:name={job_name}:not-applicable-test-root=true"
        ));
    }
    observe("job:keeper:start");
    let keeper = if root.workload_token.is_some() {
        match start_restricted_job_keeper(root, &job_name, job.0, observe) {
            Ok(keeper) => {
                observe("job:keeper:ready");
                Some(keeper)
            }
            Err(error) => {
                observe(&format!("job:keeper:error:{error:?}"));
                return Err(error);
            }
        }
    } else {
        observe("job:keeper:not-applicable-test-root=true");
        None
    };
    let mut pending_keeper = PendingJobKeeper::new(job.0, keeper);
    observe("job:resource-limits:start");
    #[cfg(test)]
    let wine_fixture =
        root.test_only_untrusted && std::env::var_os("OZMAOS_SKIP_WINE_JOB_LIMIT_TESTS").is_some();
    #[cfg(not(test))]
    let wine_fixture = false;
    let resource_limit_result = if wine_fixture {
        observe("job:resource-limits:wine-fixture-enforcement-unavailable");
        #[cfg(test)]
        {
            apply_and_verify_wine_fixture_job_limits(job.0, launch.resource_limits)
        }
        #[cfg(not(test))]
        {
            unreachable!("Wine test mode is only available in test builds")
        }
    } else {
        apply_and_verify_job_resource_limits(job.0, launch.resource_limits)
    };
    if let Err(error) = resource_limit_result {
        observe(&format!("job:resource-limits:error:{error:?}"));
        return Err(error);
    }
    let limits_verified = !wine_fixture;
    observe(&format!(
        "job:resource-limits:readback:cpu_rate_basis_points={}:job_memory_limit_bytes={}:active_process_limit={}:verified={limits_verified}",
        launch.resource_limits.cpu_rate_basis_points,
        launch.resource_limits.job_memory_limit_bytes,
        launch.resource_limits.active_process_limit,
    ));
    observe("job:resource-limits:ready");

    let image: Vec<u16> = launch
        .image
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut command = make_command_line(&launch.image, &launch.arguments);
    let directory: Vec<u16> = launch
        .working_directory
        .as_deref()
        .unwrap_or(root.path())
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    #[cfg(debug_assertions)]
    let private_window_objects = if root.workload_token.is_some()
        && boundary_probe.is_some_and(|probe| probe.private_window_objects)
    {
        let token = root.workload_token.as_ref().ok_or(BrokerFault::Denied)?;
        observe("process:create:private-window-objects:create:start");
        match PrivateWindowObjects::create_locked(
            token.restricting_sid.as_bytes(),
            _window_station_guard
                .as_ref()
                .ok_or(BrokerFault::Unavailable)?,
        ) {
            Ok(objects) => {
                observe(&format!(
                    "process:create:private-window-objects:create:ready:station={}:desktop={}",
                    objects.station_name(),
                    objects.desktop_name()
                ));
                Some(Arc::new(objects))
            }
            Err(error) => {
                observe(&format!(
                    "process:create:private-window-objects:create:error:{error}"
                ));
                return Err(BrokerFault::Denied);
            }
        }
    } else {
        None
    };
    #[cfg(not(debug_assertions))]
    let private_window_objects: Option<Arc<PrivateWindowObjects>> = None;
    let mut explicit_desktop = if root.workload_token.is_some() {
        if let Some(objects) = private_window_objects.as_deref() {
            Some(objects.desktop_binding().to_vec())
        } else {
            let station = unsafe { GetProcessWindowStation() };
            let desktop = unsafe { GetThreadDesktop(GetCurrentThreadId()) };
            if station.is_null() || desktop.is_null() {
                return Err(BrokerFault::Denied);
            }
            let mut path = user_object_name(station, "window-station")?;
            path.push('\\' as u16);
            path.extend(user_object_name(desktop, "desktop")?);
            path.push(0);
            Some(path)
        }
    } else {
        None
    };
    let mut startup: STARTUPINFOW = unsafe { zeroed() };
    startup.cb = size_of::<STARTUPINFOW>() as u32;
    if let Some(path) = explicit_desktop.as_mut() {
        startup.lpDesktop = path.as_mut_ptr();
        observe(if private_window_objects.is_some() {
            "process:create:desktop-binding:explicit-private"
        } else {
            "process:create:desktop-binding:explicit-inherited"
        });
    }
    let mut info: PROCESS_INFORMATION = unsafe { zeroed() };
    let workload_environment = if root.workload_token.is_some() {
        Some(workload_environment_block()?)
    } else {
        None
    };
    #[cfg(debug_assertions)]
    let _scoped_service_console = if root.workload_token.is_some() && boundary_probe.is_some() {
        ScopedServiceConsole::attach_if_missing(observe)
    } else {
        None
    };
    observe("process:create:start");
    let created = if let Some(token) = root.workload_token.as_ref() {
        let mut caller_token = null_mut();
        let caller_privilege = if unsafe {
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut caller_token)
        } != 0
            && !caller_token.is_null()
        {
            let caller_token = OwnedHandle(caller_token);
            token_privilege_presence_enabled(caller_token.0, 29, 0)
        } else {
            None
        };
        let mut quota_token = null_mut();
        let caller_quota_privilege =
            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut quota_token) } != 0
                && !quota_token.is_null()
            {
                let quota_token = OwnedHandle(quota_token);
                token_privilege_presence_enabled(quota_token.0, 5, 0)
            } else {
                None
            };
        let target_type = token_scalar_information(token.handle(), TokenType);
        let target_session = token_scalar_information(token.handle(), TokenSessionId);
        let target_restricted = unsafe { IsTokenRestricted(token.handle()) } != 0;
        let mut caller_thread_token = null_mut();
        let caller_thread_token_result = unsafe {
            OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut caller_thread_token)
        };
        let (caller_thread_token_present, caller_thread_seimpersonate) =
            if caller_thread_token_result != 0 && !caller_thread_token.is_null() {
                let caller_thread_token = OwnedHandle(caller_thread_token);
                (
                    true,
                    token_privilege_presence_enabled(caller_thread_token.0, 29, 0),
                )
            } else {
                let error = unsafe { GetLastError() };
                (
                    false,
                    if error == ERROR_NO_TOKEN {
                        caller_privilege
                    } else {
                        None
                    },
                )
            };
        observe(&format!(
            "process:create:token-state:caller-seimpersonate={caller_privilege:?}:caller-thread-token-present={caller_thread_token_present}:caller-effective-seimpersonate={caller_thread_seimpersonate:?}:caller-seincreasequota={caller_quota_privilege:?}:target-type={target_type:?}:target-session={target_session:?}:target-restricted={target_restricted}"
        ));
        if target_type != Some(TokenPrimary as u32)
            || target_session != Some(0)
            || !target_restricted
        {
            observe("process:create:token-state:policy-denied");
            return Err(BrokerFault::Denied);
        }
        let user_sid = token_user_sid(token.handle())?;
        if private_window_objects.is_none() {
            if let Err(error) = grant_workload_sid_to_inherited_window_objects(
                workload_journal,
                current_ace_ownership,
                &user_sid,
                &token.restricting_sid,
                #[cfg(debug_assertions)]
                boundary_probe.and_then(|probe| probe.ace_journal_crash_point),
                observe,
            ) {
                observe(&format!(
                    "process:create:workload-window-sid-grant:error:{error:?}"
                ));
                return Err(error);
            }
        }
        // The child uses either the experiment's private station/desktop or
        // the inherited objects protected by the current production policy.
        // Verify the target token's access before process creation, while the
        // service-specific user/restricting SID ACEs remain scoped to those
        // objects and the trusted launch configuration.
        observe("process:create:window-object-access:preflight-ready");
        if !observe_window_object_process_access(
            token.handle(),
            &token.restricting_sid,
            private_window_objects.as_deref(),
            observe,
        ) {
            observe("process:create:window-object-access:preflight-denied");
            return Err(BrokerFault::Denied);
        }
        #[cfg(debug_assertions)]
        let candidate_probe_command = candidate_launch_probe_command_line(&launch.image);
        #[cfg(debug_assertions)]
        let candidate_launch_probe = boundary_probe.and_then(|_| {
            workload_environment
                .as_ref()
                .map(|environment| CandidateLaunchProbeContext {
                    job: job.0,
                    image: &image,
                    command_line: &candidate_probe_command,
                    directory: &directory,
                    startup: &startup,
                    environment,
                    station: private_window_objects.as_deref().map_or_else(
                        || unsafe { GetProcessWindowStation() },
                        PrivateWindowObjects::station_handle,
                    ),
                    desktop: private_window_objects.as_deref().map_or_else(
                        || unsafe { GetThreadDesktop(GetCurrentThreadId()) },
                        PrivateWindowObjects::desktop_handle,
                    ),
                })
        });
        #[cfg(debug_assertions)]
        let diagnostic_candidate_token = observe_restricted_system_dll_access(
            token.handle(),
            &token.restricting_sid,
            launch,
            launch.working_directory.as_deref().unwrap_or(root.path()),
            workload_journal_path,
            boundary_probe,
            candidate_launch_probe.as_ref(),
            observe,
        );
        // The SCM boundary-probe fixture can opt only its diagnostic launch
        // into the exact combined candidate whose DLL, object, filesystem,
        // pipe, station/desktop, and SCM boundaries were just measured. The
        // normal configured workload token remains unchanged.
        #[cfg(debug_assertions)]
        let diagnostic_launch_token = diagnostic_candidate_token
            .as_ref()
            .filter(|_| boundary_probe.is_some() && candidate_launch_probe.is_some())
            .map_or(token.handle(), |candidate| candidate.primary.0);
        #[cfg(debug_assertions)]
        if diagnostic_launch_token != token.handle() {
            observe("process:create:diagnostic-token=builtin-users-plus-restricted");
        } else if boundary_probe.is_some() && candidate_launch_probe.is_some() {
            observe("process:create:diagnostic-token=combined-candidate-unavailable");
        }
        unsafe {
            CreateProcessAsUserW(
                #[cfg(debug_assertions)]
                diagnostic_launch_token,
                #[cfg(not(debug_assertions))]
                token.handle(),
                image.as_ptr(),
                command.as_mut_ptr(),
                null_mut(),
                null_mut(),
                0,
                CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                workload_environment
                    .as_ref()
                    .expect("restricted workload token has a minimal environment")
                    .as_ptr()
                    .cast(),
                directory.as_ptr(),
                &startup,
                &mut info,
            )
        }
    } else {
        unsafe {
            CreateProcessW(
                image.as_ptr(),
                command.as_mut_ptr(),
                null(),
                null(),
                0,
                CREATE_SUSPENDED,
                null(),
                directory.as_ptr(),
                &startup,
                &mut info,
            )
        }
    };
    if created == 0 {
        let ntstatus = unsafe { RtlGetLastNtStatus() } as u32;
        let error = unsafe { GetLastError() };
        observe(&format!(
            "process:create:error:win32={error}:ntstatus={ntstatus:#010x}"
        ));
        if let Some(token) = root.workload_token.as_ref() {
            let access = observe_window_object_process_access(
                token.handle(),
                &token.restricting_sid,
                private_window_objects.as_deref(),
                observe,
            );
            observe(&format!(
                "process:create:window-object-access:after-create-failure={access}"
            ));
            #[cfg(debug_assertions)]
            probe_service_token_process_creation(
                job.0, launch, &image, &directory, &startup, observe,
            );
            #[cfg(debug_assertions)]
            probe_explicit_environment_process_creation(
                job.0,
                token.handle(),
                "restricted-token",
                launch,
                &image,
                &directory,
                &startup,
                observe,
            );
            #[cfg(debug_assertions)]
            probe_as_user_process_creation(
                job.0,
                token.handle(),
                launch,
                &image,
                &directory,
                &startup,
                observe,
            );
            #[cfg(debug_assertions)]
            probe_inherited_process_creation(job.0, launch, &image, &directory, &startup, observe);
        }
        return Err(map_win32_error(error));
    }
    observe(&format!(
        "process:create:ready:pid={}:job_name={job_name}",
        info.dwProcessId
    ));
    let process = OwnedHandle(info.hProcess);
    let thread = OwnedHandle(info.hThread);
    if let Some(token) = root.workload_token.as_ref() {
        if !observe_window_object_process_access(
            token.handle(),
            &token.restricting_sid,
            private_window_objects.as_deref(),
            observe,
        ) {
            observe("process:create:window-object-access:readback-denied");
            unsafe {
                TerminateProcess(process.0, 1);
                WaitForSingleObject(process.0, 30_000);
            }
            return Err(BrokerFault::Denied);
        }
    }
    observe("job:assign:start");
    if unsafe { AssignProcessToJobObject(job.0, process.0) } == 0 {
        let error = unsafe { GetLastError() };
        observe(&format!("job:assign:error:win32={error}"));
        unsafe {
            TerminateProcess(process.0, 1);
            WaitForSingleObject(process.0, 30_000);
        }
        return Err(map_win32_error(error));
    }
    observe("job:assign:ready");
    Ok(StagedChild {
        process: Some(process),
        thread: Some(thread),
        job: Some(job),
        job_name,
        keeper: pending_keeper.take(),
        preparing_intent,
        window_objects: private_window_objects,
    })
}

fn workload_environment_block() -> Result<Vec<u16>, BrokerFault> {
    let mut capacity = 260usize;
    let system_root = loop {
        let mut buffer = vec![0u16; capacity];
        let written = unsafe { GetWindowsDirectoryW(buffer.as_mut_ptr(), capacity as u32) };
        if written == 0 {
            return Err(last_error());
        }
        if written < capacity as u32 {
            buffer.truncate(written as usize);
            break buffer;
        }
        capacity = (written as usize).saturating_add(1);
        if capacity > 32_767 {
            return Err(BrokerFault::Unavailable);
        }
    };
    let mut block = "SystemRoot=".encode_utf16().collect::<Vec<_>>();
    block.extend(system_root);
    block.push(0);
    block.push(0);
    Ok(block)
}

#[cfg(debug_assertions)]
fn probe_service_token_process_creation(
    job: HANDLE,
    launch: &NativeProcessLaunch,
    image: &[u16],
    directory: &[u16],
    startup: &STARTUPINFOW,
    observe: &mut impl FnMut(&str),
) {
    let mut caller_token = null_mut();
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY,
            &mut caller_token,
        )
    } == 0
        || caller_token.is_null()
    {
        observe(&format!(
            "process:create:service-token-control:open-error:{}",
            unsafe { GetLastError() }
        ));
        return;
    }
    let caller_token = OwnedHandle(caller_token);
    let mut command = make_command_line(&launch.image, &launch.arguments);
    let mut info: PROCESS_INFORMATION = unsafe { zeroed() };
    observe("process:create:service-token-control:start");
    if unsafe {
        CreateProcessWithTokenW(
            caller_token.0,
            0,
            image.as_ptr(),
            command.as_mut_ptr(),
            CREATE_SUSPENDED,
            null(),
            directory.as_ptr(),
            startup,
            &mut info,
        )
    } == 0
    {
        let ntstatus = unsafe { RtlGetLastNtStatus() } as u32;
        let error = unsafe { GetLastError() };
        observe(&format!(
            "process:create:service-token-control:error:win32={error}:ntstatus={ntstatus:#010x}"
        ));
        probe_explicit_environment_process_creation(
            job,
            caller_token.0,
            "service-token",
            launch,
            image,
            directory,
            startup,
            observe,
        );
        return;
    }
    let process = OwnedHandle(info.hProcess);
    let thread = OwnedHandle(info.hThread);
    observe("process:create:service-token-control:created-suspended");
    if unsafe { AssignProcessToJobObject(job, process.0) } == 0 {
        let error = unsafe { GetLastError() };
        observe(&format!(
            "process:create:service-token-control:job-assign-error:win32={error}"
        ));
    } else {
        observe("process:create:service-token-control:job-assigned");
    }
    let terminated = unsafe { TerminateProcess(process.0, 1) } != 0;
    let waited = unsafe { WaitForSingleObject(process.0, 30_000) } == WAIT_OBJECT_0;
    observe(&format!(
        "process:create:service-token-control:terminated={terminated}:waited={waited}"
    ));
    drop(thread);
}

#[cfg(debug_assertions)]
fn probe_explicit_environment_process_creation(
    job: HANDLE,
    token: HANDLE,
    token_label: &str,
    launch: &NativeProcessLaunch,
    image: &[u16],
    directory: &[u16],
    startup: &STARTUPINFOW,
    observe: &mut impl FnMut(&str),
) {
    // CreateProcessWithTokenW builds a profile-derived environment when
    // lpEnvironment is NULL. Compare it with CreateProcessW semantics by
    // passing the service's explicit Unicode environment. This probe is
    // debug-only; the child stays suspended and is terminated before it runs.
    let environment = unsafe { GetEnvironmentStringsW() };
    if environment.is_null() {
        observe(&format!(
            "process:create:{token_label}-explicit-environment:environment-error:{}",
            unsafe { GetLastError() }
        ));
        return;
    }

    let mut command = make_command_line(&launch.image, &launch.arguments);
    let mut info: PROCESS_INFORMATION = unsafe { zeroed() };
    observe(&format!(
        "process:create:{token_label}-explicit-environment:start"
    ));
    let created = unsafe {
        CreateProcessWithTokenW(
            token,
            0,
            image.as_ptr(),
            command.as_mut_ptr(),
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            environment.cast(),
            directory.as_ptr(),
            startup,
            &mut info,
        )
    };
    let error = if created == 0 {
        Some((unsafe { GetLastError() }, unsafe { RtlGetLastNtStatus() }
            as u32))
    } else {
        None
    };
    unsafe { FreeEnvironmentStringsW(environment) };
    if let Some((error, ntstatus)) = error {
        observe(&format!(
            "process:create:{token_label}-explicit-environment:error:win32={error}:ntstatus={ntstatus:#010x}"
        ));
        return;
    }

    let process = OwnedHandle(info.hProcess);
    let thread = OwnedHandle(info.hThread);
    observe(&format!(
        "process:create:{token_label}-explicit-environment:created-suspended"
    ));
    if unsafe { AssignProcessToJobObject(job, process.0) } == 0 {
        observe(&format!(
            "process:create:{token_label}-explicit-environment:job-assign-error:win32={}",
            unsafe { GetLastError() }
        ));
    } else {
        observe(&format!(
            "process:create:{token_label}-explicit-environment:job-assigned"
        ));
    }
    let terminated = unsafe { TerminateProcess(process.0, 1) } != 0;
    let waited = unsafe { WaitForSingleObject(process.0, 30_000) } == WAIT_OBJECT_0;
    observe(&format!(
        "process:create:{token_label}-explicit-environment:terminated={terminated}:waited={waited}"
    ));
    drop(thread);
}

#[cfg(debug_assertions)]
fn probe_as_user_process_creation(
    job: HANDLE,
    token: HANDLE,
    launch: &NativeProcessLaunch,
    image: &[u16],
    directory: &[u16],
    startup: &STARTUPINFOW,
    observe: &mut impl FnMut(&str),
) {
    // Compare the other documented API that accepts the same restricted
    // primary token. The service lacks SeIncreaseQuotaPrivilege, so this may
    // fail before child creation; do not grant that privilege for diagnostics.
    let environment = unsafe { GetEnvironmentStringsW() };
    if environment.is_null() {
        observe(&format!(
            "process:create:as-user:environment-error:{}",
            unsafe { GetLastError() }
        ));
        return;
    }

    let mut command = make_command_line(&launch.image, &launch.arguments);
    let mut info: PROCESS_INFORMATION = unsafe { zeroed() };
    observe("process:create:as-user:start");
    let created = unsafe {
        CreateProcessAsUserW(
            token,
            image.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            environment.cast(),
            directory.as_ptr(),
            startup,
            &mut info,
        )
    };
    let error = if created == 0 {
        Some((unsafe { GetLastError() }, unsafe { RtlGetLastNtStatus() }
            as u32))
    } else {
        None
    };
    unsafe { FreeEnvironmentStringsW(environment) };
    if let Some((error, ntstatus)) = error {
        observe(&format!(
            "process:create:as-user:error:win32={error}:ntstatus={ntstatus:#010x}"
        ));
        return;
    }

    let process = OwnedHandle(info.hProcess);
    let thread = OwnedHandle(info.hThread);
    observe("process:create:as-user:created-suspended");
    if unsafe { AssignProcessToJobObject(job, process.0) } == 0 {
        observe(&format!(
            "process:create:as-user:job-assign-error:win32={}",
            unsafe { GetLastError() }
        ));
    } else {
        observe("process:create:as-user:job-assigned");
    }
    let terminated = unsafe { TerminateProcess(process.0, 1) } != 0;
    let waited = unsafe { WaitForSingleObject(process.0, 30_000) } == WAIT_OBJECT_0;
    observe(&format!(
        "process:create:as-user:terminated={terminated}:waited={waited}"
    ));
    drop(thread);
}

#[cfg(debug_assertions)]
fn probe_inherited_process_creation(
    job: HANDLE,
    launch: &NativeProcessLaunch,
    image: &[u16],
    directory: &[u16],
    startup: &STARTUPINFOW,
    observe: &mut impl FnMut(&str),
) {
    let mut command = make_command_line(&launch.image, &launch.arguments);
    let mut info: PROCESS_INFORMATION = unsafe { zeroed() };
    observe("process:create:inherited-token-control:start");
    if unsafe {
        CreateProcessW(
            image.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_SUSPENDED,
            null(),
            directory.as_ptr(),
            startup,
            &mut info,
        )
    } == 0
    {
        let ntstatus = unsafe { RtlGetLastNtStatus() } as u32;
        let error = unsafe { GetLastError() };
        observe(&format!(
            "process:create:inherited-token-control:error:win32={error}:ntstatus={ntstatus:#010x}"
        ));
        return;
    }
    let process = OwnedHandle(info.hProcess);
    let thread = OwnedHandle(info.hThread);
    observe("process:create:inherited-token-control:created-suspended");
    if unsafe { AssignProcessToJobObject(job, process.0) } == 0 {
        let error = unsafe { GetLastError() };
        observe(&format!(
            "process:create:inherited-token-control:job-assign-error:win32={error}"
        ));
    } else {
        observe("process:create:inherited-token-control:job-assigned");
    }
    let terminated = unsafe { TerminateProcess(process.0, 1) } != 0;
    let waited = unsafe { WaitForSingleObject(process.0, 30_000) } == WAIT_OBJECT_0;
    observe(&format!(
        "process:create:inherited-token-control:terminated={terminated}:waited={waited}"
    ));
    drop(thread);
}

fn observe_window_object_process_access(
    target_primary_token: HANDLE,
    expected_restricting_sid: &WorkloadRestrictingSid,
    private_objects: Option<&PrivateWindowObjects>,
    observe: &mut impl FnMut(&str),
) -> bool {
    let station = private_objects
        .map(PrivateWindowObjects::station_handle)
        .unwrap_or_else(|| unsafe { GetProcessWindowStation() });
    let desktop = private_objects
        .map(PrivateWindowObjects::desktop_handle)
        .unwrap_or_else(|| unsafe { GetThreadDesktop(GetCurrentThreadId()) });
    let station_access = if station.is_null() {
        observe("process:create:window-station:unavailable");
        false
    } else {
        observe_user_object_process_access(
            station,
            "window-station",
            WINDOW_STATION_ALL_ACCESS,
            target_primary_token,
            expected_restricting_sid,
            observe,
        )
    };
    let desktop_access = if desktop.is_null() {
        observe("process:create:desktop:unavailable");
        false
    } else {
        observe_user_object_process_access(
            desktop,
            "desktop",
            DESKTOP_ALL_ACCESS,
            target_primary_token,
            expected_restricting_sid,
            observe,
        )
    };
    station_access && desktop_access
}

fn grant_workload_sid_to_inherited_window_objects(
    journal: Option<&Arc<Mutex<Connection>>>,
    current_ace_ownership: &Arc<Mutex<CurrentManagerAceOwnership>>,
    user_sid: &[u8],
    restricting_sid: &WorkloadRestrictingSid,
    #[cfg(debug_assertions)] crash_point: Option<AceJournalCrashPoint>,
    observe: &mut impl FnMut(&str),
) -> Result<(), BrokerFault> {
    let inherited_station = unsafe { GetProcessWindowStation() };
    if inherited_station.is_null() {
        observe("process:create:window-station:unavailable");
        return Err(BrokerFault::Denied);
    }
    let station_name = user_object_name(inherited_station, "window-station")?;
    let station = Arc::new(open_user_object_for_security(
        inherited_station,
        false,
        "window-station",
    )?);
    grant_workload_sid_to_user_object(
        station.0,
        station.clone(),
        None,
        "window-station",
        "window_station",
        &station_name,
        &station_name,
        WINDOW_STATION_ALL_ACCESS,
        user_sid,
        restricting_sid,
        journal,
        current_ace_ownership,
        #[cfg(debug_assertions)]
        crash_point,
        observe,
    )?;

    let inherited_desktop = unsafe { GetThreadDesktop(GetCurrentThreadId()) };
    if inherited_desktop.is_null() {
        observe("process:create:desktop:unavailable");
        return Err(BrokerFault::Denied);
    }
    let desktop = Arc::new(open_user_object_for_security(
        inherited_desktop,
        true,
        "desktop",
    )?);
    grant_workload_sid_to_user_object(
        desktop.0,
        desktop.clone(),
        Some(station.clone()),
        "desktop",
        "desktop",
        &user_object_name(inherited_desktop, "desktop")?,
        &station_name,
        DESKTOP_ALL_ACCESS,
        user_sid,
        restricting_sid,
        journal,
        current_ace_ownership,
        #[cfg(debug_assertions)]
        crash_point,
        observe,
    )?;
    Ok(())
}

fn open_user_object_for_security(
    inherited_object: HANDLE,
    desktop: bool,
    label: &str,
) -> Result<UserObjectHandle, BrokerFault> {
    let mut name = user_object_name(inherited_object, label)?;
    name.push(0);
    // Retain the object-name query right as well as the security rights.
    // GetUserObjectInformationW(UOI_NAME) denies a handle opened with only
    // READ_CONTROL | WRITE_DAC on native Windows.
    let desired_access = READ_CONTROL
        | WRITE_DAC
        | if desktop {
            DESKTOP_READOBJECTS
        } else {
            WINSTA_READATTRIBUTES
        };
    let handle = if desktop {
        unsafe { OpenDesktopW(name.as_ptr(), 0, 0, desired_access) }
    } else {
        unsafe { OpenWindowStationW(name.as_ptr(), 0, desired_access) }
    };
    if handle.is_null() {
        return Err(win32_failure(&format!("open {label} with WRITE_DAC")));
    }
    Ok(UserObjectHandle(handle, desktop))
}

fn user_object_name(inherited_object: HANDLE, label: &str) -> Result<Vec<u16>, BrokerFault> {
    let mut required = 0;
    let _ = unsafe {
        GetUserObjectInformationW(inherited_object, UOI_NAME, null_mut(), 0, &mut required)
    };
    if required < size_of::<u16>() as u32 || required > 64 * 1024 {
        return Err(BrokerFault::Denied);
    }
    let mut name = vec![0u16; (required as usize).div_ceil(size_of::<u16>())];
    let mut written = 0;
    if unsafe {
        GetUserObjectInformationW(
            inherited_object,
            UOI_NAME,
            name.as_mut_ptr().cast(),
            (name.len() * size_of::<u16>()) as u32,
            &mut written,
        )
    } == 0
        || written < size_of::<u16>() as u32
    {
        let error = unsafe { GetLastError() };
        return Err(win32_failure(&format!(
            "GetUserObjectInformationW({label} name, Win32 {error})"
        )));
    }
    let Some(terminator) = name.iter().position(|unit| *unit == 0) else {
        return Err(BrokerFault::Denied);
    };
    if terminator == 0 {
        return Err(BrokerFault::Denied);
    }
    name.truncate(terminator);
    Ok(name)
}

struct UserObjectHandle(HANDLE, bool);

// These USER object handles are process-wide resources and the APIs used here
// do not bind their ownership to the opening thread. They are only stored and
// dropped through the manager's mutex-protected ownership registry.
unsafe impl Send for UserObjectHandle {}
unsafe impl Sync for UserObjectHandle {}

impl Drop for UserObjectHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                if self.1 {
                    CloseDesktop(self.0);
                } else {
                    CloseWindowStation(self.0);
                }
            }
        }
    }
}

fn grant_workload_sid_to_user_object(
    object: HANDLE,
    retained_handle: Arc<UserObjectHandle>,
    parent_station_handle: Option<Arc<UserObjectHandle>>,
    label: &str,
    object_kind: &str,
    object_name: &[u16],
    parent_station_name: &[u16],
    generic_all_mapping: u32,
    user_sid: &[u8],
    restricting_sid: &WorkloadRestrictingSid,
    journal: Option<&Arc<Mutex<Connection>>>,
    current_ace_ownership: &Arc<Mutex<CurrentManagerAceOwnership>>,
    #[cfg(debug_assertions)] crash_point: Option<AceJournalCrashPoint>,
    observe: &mut impl FnMut(&str),
) -> Result<(), BrokerFault> {
    let (descriptor, _dacl, metadata) = get_user_object_security_descriptor(object, label)?;
    let absolute = absolute_security_descriptor(descriptor.0, label)?;
    let mapping = GENERIC_MAPPING {
        GenericRead: 0,
        GenericWrite: 0,
        GenericExecute: 0,
        GenericAll: generic_all_mapping,
    };
    let caller_token = open_current_impersonation_token()?;
    check_access_granted(
        absolute.descriptor(),
        caller_token.0,
        &mapping,
        WRITE_DAC,
        label,
    )?;
    let object_name_text = String::from_utf16(object_name).map_err(|_| BrokerFault::Denied)?;
    let parent_station_name_text =
        String::from_utf16(parent_station_name).map_err(|_| BrokerFault::Denied)?;
    let baseline = if let Some(journal) = journal {
        load_object_baseline_metadata(
            journal,
            object_kind,
            &parent_station_name_text,
            &object_name_text,
        )?
        .unwrap_or_else(|| metadata.clone())
    } else {
        metadata.clone()
    };
    if baseline.owner_sid != metadata.owner_sid || baseline.group_sid != metadata.group_sid {
        return Err(BrokerFault::Denied);
    }

    let object_kind_key = CurrentAceObjectKind::from_journal_name(object_kind)?;
    let object_key = CurrentAceObjectKey {
        object_kind: object_kind_key,
        parent_station_name: parent_station_name_text.clone(),
        object_name: object_name_text.clone(),
    };
    for sid in [user_sid, restricting_sid.as_bytes()] {
        grant_exact_journaled_allow_ace(
            object,
            label,
            object_kind,
            &parent_station_name_text,
            object_name,
            &baseline,
            sid,
            generic_all_mapping,
            journal,
            retained_handle.clone(),
            parent_station_handle.clone(),
            current_ace_ownership,
            &object_key,
            #[cfg(debug_assertions)]
            crash_point,
            observe,
        )?;
    }
    let (_readback_descriptor, readback_dacl, _) =
        get_user_object_security_descriptor(object, label)?;
    if !dacl_has_exact_allow(readback_dacl, user_sid, generic_all_mapping, 0)?
        || !dacl_has_exact_allow(
            readback_dacl,
            restricting_sid.as_bytes(),
            generic_all_mapping,
            0,
        )?
    {
        observe(&format!(
            "process:create:{label}:restricted-sid-acl-readback=missing"
        ));
        return Err(BrokerFault::Denied);
    }
    observe(&format!(
        "process:create:{label}:restricted-sid-acl-readback=granted"
    ));
    Ok(())
}

#[derive(Clone)]
struct WindowObjectMetadata {
    // Windows exposes no durable identifier for these user objects. These
    // fields are a fail-closed fingerprint for cleanup comparisons; a reused
    // name with identical metadata is still ambiguous, so crash cleanup stays
    // disabled until the owner can retain or independently identify the object.
    owner_sid: Vec<u8>,
    group_sid: Vec<u8>,
    dacl_hash: [u8; 32],
}

fn sha256_acl(dacl: *mut ACL) -> Result<[u8; 32], BrokerFault> {
    if dacl.is_null() || unsafe { IsValidAcl(dacl) } == 0 {
        return Err(BrokerFault::Denied);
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
    {
        return Err(BrokerFault::Denied);
    }
    let mut hasher = Sha256::new();
    hasher.update([unsafe { (*dacl).AclRevision }]);
    hasher.update(information.AceCount.to_le_bytes());
    for index in 0..information.AceCount {
        let mut ace = null_mut();
        if unsafe { GetAce(dacl, index, &mut ace) } == 0 || ace.is_null() {
            return Err(BrokerFault::Denied);
        }
        let size = usize::from(unsafe { (*ace.cast::<ACE_HEADER>()).AceSize });
        if size < size_of::<ACE_HEADER>() {
            return Err(BrokerFault::Denied);
        }
        hasher.update(unsafe { std::slice::from_raw_parts(ace.cast::<u8>(), size) });
    }
    Ok(hasher.finalize().into())
}

fn journaled_ace_state(
    journal: &Arc<Mutex<Connection>>,
    object_kind: &str,
    parent_station_name: &str,
    object_name: &str,
    trustee_sid: &[u8],
    access_mask: u32,
) -> Result<Option<(String, Vec<u8>, Vec<u8>, Vec<u8>)>, BrokerFault> {
    let connection = journal.lock().map_err(|_| BrokerFault::Unavailable)?;
    connection
        .query_row(
            "SELECT ownership_state,owner_sid,group_sid,baseline_dacl_sha256 FROM window_object_ace_ownership WHERE object_kind=?1 AND parent_station_name=?2 AND object_name=?3 AND identity_state='resolved' AND ace_type=0 AND ace_flags=0 AND access_mask=?4 AND trustee_sid=?5",
            params![object_kind, parent_station_name, object_name, access_mask as i64, trustee_sid],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()
        .map_err(map_journal_sqlite_error)
}

fn has_legacy_unresolved_desktop_ace(
    journal: &Arc<Mutex<Connection>>,
    object_name: &str,
    trustee_sid: &[u8],
    access_mask: u32,
) -> Result<bool, BrokerFault> {
    let connection = journal.lock().map_err(|_| BrokerFault::Unavailable)?;
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM window_object_ace_ownership WHERE object_kind='desktop' AND identity_state='legacy_unresolved' AND parent_station_name='' AND object_name COLLATE NOCASE=?1 AND ace_type=0 AND ace_flags=0 AND access_mask=?2 AND trustee_sid=?3)",
            params![object_name, access_mask as i64, trustee_sid],
            |row| row.get(0),
        )
        .map_err(map_journal_sqlite_error)
}

fn guard_legacy_unresolved_desktop_ace_write(
    journal: &Arc<Mutex<Connection>>,
    object_kind: &str,
    object_name: &str,
    trustee_sid: &[u8],
    access_mask: u32,
) -> Result<(), BrokerFault> {
    if object_kind == "desktop"
        && has_legacy_unresolved_desktop_ace(journal, object_name, trustee_sid, access_mask)?
    {
        return Err(BrokerFault::Denied);
    }
    Ok(())
}

fn load_object_baseline_metadata(
    journal: &Arc<Mutex<Connection>>,
    object_kind: &str,
    parent_station_name: &str,
    object_name: &str,
) -> Result<Option<WindowObjectMetadata>, BrokerFault> {
    let connection = journal.lock().map_err(|_| BrokerFault::Unavailable)?;
    connection
        .query_row(
            "SELECT owner_sid,group_sid,baseline_dacl_sha256 FROM window_object_ace_ownership WHERE object_kind=?1 AND parent_station_name=?2 AND object_name=?3 AND identity_state='resolved' LIMIT 1",
            params![object_kind, parent_station_name, object_name],
            |row| {
                let owner_sid: Vec<u8> = row.get(0)?;
                let group_sid: Vec<u8> = row.get(1)?;
                let hash: Vec<u8> = row.get(2)?;
                Ok((owner_sid, group_sid, hash))
            },
        )
        .optional()
        .map_err(map_journal_sqlite_error)?
        .map(|(owner_sid, group_sid, hash)| {
            let dacl_hash: [u8; 32] = hash.try_into().map_err(|_| BrokerFault::Unavailable)?;
            Ok(WindowObjectMetadata { owner_sid, group_sid, dacl_hash })
        })
        .transpose()
}

fn verify_dacl_is_baseline_plus_installed_aces(
    journal: &Arc<Mutex<Connection>>,
    object_kind: &str,
    parent_station_name: &str,
    object_name: &str,
    dacl: *mut ACL,
    metadata: &WindowObjectMetadata,
) -> Result<Vec<PendingAceReconciliation>, BrokerFault> {
    // The launch mutex serializes this service's object edits, and this
    // immediate transaction serializes journal state while the live DACL is
    // classified and pending rows are repaired.
    let mut connection = journal.lock().map_err(|_| BrokerFault::Unavailable)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_journal_sqlite_error)?;
    let mut statement = transaction
        .prepare("SELECT ace_flags,access_mask,trustee_sid,owner_sid,group_sid,baseline_dacl_sha256,ownership_state FROM window_object_ace_ownership WHERE object_kind=?1 AND parent_station_name=?2 AND object_name=?3 AND identity_state='resolved' ORDER BY ace_flags,access_mask,trustee_sid")
        .map_err(map_journal_sqlite_error)?;
    let rows = statement
        .query_map(
            params![object_kind, parent_station_name, object_name],
            |row| {
                Ok((
                    row.get::<_, u8>(0)?,
                    row.get::<_, u32>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                    row.get::<_, String>(6)?,
                ))
            },
        )
        .map_err(map_journal_sqlite_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_journal_sqlite_error)?;
    if rows.is_empty() {
        if sha256_acl(dacl)? != metadata.dacl_hash {
            return Err(BrokerFault::Denied);
        }
        drop(statement);
        transaction.commit().map_err(map_journal_sqlite_error)?;
        return Ok(Vec::new());
    }
    drop(statement);
    let mut expected_baseline: Option<[u8; 32]> = None;
    let mut owned_aces = Vec::with_capacity(rows.len());
    for (flags, mask, sid, owner, group, baseline, state) in &rows {
        if *flags != 0
            || !matches!(state.as_str(), "installed" | "pending")
            || *owner != metadata.owner_sid
            || *group != metadata.group_sid
            || baseline.len() != 32
        {
            return Err(BrokerFault::Denied);
        }
        let baseline: [u8; 32] = baseline
            .as_slice()
            .try_into()
            .map_err(|_| BrokerFault::Denied)?;
        if expected_baseline.is_some_and(|expected| expected != baseline) {
            return Err(BrokerFault::Denied);
        }
        expected_baseline.get_or_insert(baseline);
        owned_aces.push((*flags, *mask, sid.as_slice(), state.as_str()));
    }
    let mut info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    if unsafe {
        GetAclInformation(
            dacl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
        || info.AceCount > 4096
    {
        return Err(BrokerFault::Denied);
    }
    let mut removed_indices = BTreeSet::new();
    let mut pending_installed = Vec::new();
    let mut pending_absent = Vec::new();
    let mut reconciliations = Vec::new();
    for (flags, mask, sid, state) in owned_aces {
        let mut found = None;
        for index in 0..info.AceCount {
            let mut raw = null_mut();
            if unsafe { GetAce(dacl, index, &mut raw) } == 0 || raw.is_null() {
                return Err(BrokerFault::Denied);
            }
            if ace_matches_exact(raw, sid, mask, flags)? {
                if found.replace(index).is_some() {
                    return Err(BrokerFault::Denied);
                }
            }
        }
        match (state, found) {
            ("installed", Some(index)) => {
                removed_indices.insert(index);
            }
            ("installed", None) => return Err(BrokerFault::Denied),
            ("pending", Some(index)) => {
                removed_indices.insert(index);
                pending_installed.push((mask, sid.to_vec()));
                reconciliations.push(PendingAceReconciliation::Installed);
            }
            ("pending", None) => {
                pending_absent.push((mask, sid.to_vec()));
                reconciliations.push(PendingAceReconciliation::Absent);
            }
            _ => return Err(BrokerFault::Denied),
        }
    }
    let normalized = build_dacl_without_ace_indices(dacl, &removed_indices)?;
    if sha256_acl(normalized.as_ptr().cast_mut().cast())?
        != expected_baseline.ok_or(BrokerFault::Denied)?
    {
        return Err(BrokerFault::Denied);
    }
    for (mask, sid) in pending_installed {
        let changed = transaction
            .execute(
                "UPDATE window_object_ace_ownership SET ownership_state='installed' WHERE object_kind=?1 AND parent_station_name=?2 AND object_name=?3 AND identity_state='resolved' AND ace_type=0 AND ace_flags=0 AND access_mask=?4 AND trustee_sid=?5 AND ownership_state='pending'",
                params![object_kind, parent_station_name, object_name, mask as i64, sid],
            )
            .map_err(map_journal_sqlite_error)?;
        if changed != 1 {
            return Err(BrokerFault::Unavailable);
        }
    }
    for (mask, sid) in pending_absent {
        let changed = transaction
            .execute(
                "DELETE FROM window_object_ace_ownership WHERE object_kind=?1 AND parent_station_name=?2 AND object_name=?3 AND identity_state='resolved' AND ace_type=0 AND ace_flags=0 AND access_mask=?4 AND trustee_sid=?5 AND ownership_state='pending'",
                params![object_kind, parent_station_name, object_name, mask as i64, sid],
            )
            .map_err(map_journal_sqlite_error)?;
        if changed != 1 {
            return Err(BrokerFault::Unavailable);
        }
    }
    transaction.commit().map_err(map_journal_sqlite_error)?;
    Ok(reconciliations)
}

struct CurrentAceCleanupOutcome {
    removed_aces: usize,
}

fn cleanup_current_manager_ace_object(
    journal: &Arc<Mutex<Connection>>,
    key: &CurrentAceObjectKey,
    handle: &UserObjectHandle,
    parent_station_handle: Option<&Arc<UserObjectHandle>>,
    tracked_tuples: &BTreeSet<CurrentAceTuple>,
    observe: &mut impl FnMut(&'static str),
) -> Result<CurrentAceCleanupOutcome, BrokerFault> {
    observe("validate-handle-kind");
    let is_desktop = key.object_kind == CurrentAceObjectKind::Desktop;
    if handle.1 != is_desktop || tracked_tuples.is_empty() {
        return Err(BrokerFault::Denied);
    }
    observe("read-retained-object-name");
    let actual_name = user_object_name(handle.0, key.object_kind.as_journal_name())?;
    observe("decode-retained-object-name");
    let actual_name = String::from_utf16(&actual_name).map_err(|_| BrokerFault::Denied)?;
    observe("compare-retained-object-name");
    if actual_name != key.object_name {
        return Err(BrokerFault::Denied);
    }
    observe("validate-parent-station-handle");
    match (key.object_kind, parent_station_handle) {
        (CurrentAceObjectKind::WindowStation, None)
            if key.parent_station_name == key.object_name => {}
        (CurrentAceObjectKind::Desktop, Some(parent)) if !parent.1 => {
            observe("read-parent-station-name");
            let parent_name = user_object_name(parent.0, "desktop-parent-window-station")?;
            observe("decode-parent-station-name");
            let parent_name = String::from_utf16(&parent_name).map_err(|_| BrokerFault::Denied)?;
            observe("compare-parent-station-name");
            if parent_name != key.parent_station_name {
                return Err(BrokerFault::Denied);
            }
        }
        _ => return Err(BrokerFault::Denied),
    }

    observe("read-current-security-descriptor");
    let (_descriptor, dacl, metadata) =
        get_user_object_security_descriptor(handle.0, key.object_kind.as_journal_name())?;
    observe("load-baseline-metadata");
    let baseline = load_object_baseline_metadata(
        journal,
        key.object_kind.as_journal_name(),
        &key.parent_station_name,
        &key.object_name,
    )?
    .unwrap_or_else(|| metadata.clone());
    if baseline.owner_sid != metadata.owner_sid || baseline.group_sid != metadata.group_sid {
        return Err(BrokerFault::Denied);
    }
    observe("check-legacy-desktop-rows");
    for tuple in tracked_tuples {
        if has_legacy_unresolved_desktop_ace(
            journal,
            &key.object_name,
            &tuple.trustee_sid,
            tuple.access_mask,
        )? {
            return Err(BrokerFault::Denied);
        }
    }
    observe("check-untracked-pending-rows");
    ensure_no_untracked_pending_ace_rows(journal, key, tracked_tuples)?;
    // This validates every resolved installed row on the exact object before
    // any row or DACL is changed. Pending tuples created by this manager are
    // reconciled here; pending rows from older manager lifetimes were rejected
    // by the scoped check above.
    observe("verify-baseline-plus-installed-aces");
    verify_dacl_is_baseline_plus_installed_aces(
        journal,
        key.object_kind.as_journal_name(),
        &key.parent_station_name,
        &key.object_name,
        dacl,
        &baseline,
    )?;

    // Re-read after pending-row reconciliation so ACE indices refer to the
    // exact ACL that will be copied for this mutation.
    observe("reread-current-security-descriptor");
    let (_descriptor, current_dacl, current_metadata) =
        get_user_object_security_descriptor(handle.0, key.object_kind.as_journal_name())?;
    if current_metadata.owner_sid != baseline.owner_sid
        || current_metadata.group_sid != baseline.group_sid
    {
        return Err(BrokerFault::Denied);
    }
    observe("mark-tracked-rows-cleanup-pending");
    let (cleanup_rows, removed_indices) = mark_tracked_ace_rows_cleanup_pending(
        journal,
        key,
        tracked_tuples,
        &baseline,
        current_dacl,
    )?;
    if cleanup_rows.is_empty() {
        // The only tracked rows may have been pending-but-absent and removed
        // by the verifier. Its baseline check above proves this DACL is already
        // in the saved state.
        return Ok(CurrentAceCleanupOutcome { removed_aces: 0 });
    }

    observe("build-cleanup-dacl");
    let mut new_dacl_storage = build_dacl_without_ace_indices(current_dacl, &removed_indices)?;
    let new_dacl = new_dacl_storage.as_mut_ptr().cast::<ACL>();
    observe("prepare-cleanup-security-descriptor");
    let (descriptor, _, _) =
        get_user_object_security_descriptor(handle.0, key.object_kind.as_journal_name())?;
    let absolute = absolute_security_descriptor(descriptor.0, key.object_kind.as_journal_name())?;
    if unsafe { SetSecurityDescriptorDacl(absolute.descriptor(), 1, new_dacl, 0) } == 0 {
        return Err(BrokerFault::Unavailable);
    }
    let requested = DACL_SECURITY_INFORMATION;
    // As with grant, Windows offers no conditional DACL write. The exact
    // pre-write check, process-wide launch lock, and mandatory readback catch
    // ordinary drift; concurrent external DACL writers remain outside the
    // serialization boundary.
    observe("write-cleanup-dacl");
    if unsafe { SetUserObjectSecurity(handle.0, &requested, absolute.descriptor()) } == 0 {
        let error = unsafe { GetLastError() };
        observe(if error == 5 {
            "write-cleanup-dacl-win32-5"
        } else {
            "write-cleanup-dacl-other-error"
        });
        return Err(map_win32_error(error));
    }
    observe("readback-cleanup-security-descriptor");
    let (_readback_descriptor, readback_dacl, readback_metadata) =
        get_user_object_security_descriptor(handle.0, key.object_kind.as_journal_name())?;
    if readback_metadata.owner_sid != baseline.owner_sid
        || readback_metadata.group_sid != baseline.group_sid
    {
        return Err(BrokerFault::Denied);
    }
    observe("verify-cleanup-dacl-baseline");
    verify_dacl_after_current_manager_cleanup(
        journal,
        key,
        tracked_tuples,
        &cleanup_rows,
        readback_dacl,
        &readback_metadata,
        &baseline,
    )?;
    observe("delete-cleanup-pending-rows");
    delete_current_cleanup_pending_rows(journal, key, &cleanup_rows)?;
    Ok(CurrentAceCleanupOutcome {
        removed_aces: cleanup_rows.len(),
    })
}

fn ensure_no_untracked_pending_ace_rows(
    journal: &Arc<Mutex<Connection>>,
    key: &CurrentAceObjectKey,
    tracked_tuples: &BTreeSet<CurrentAceTuple>,
) -> Result<(), BrokerFault> {
    let connection = journal.lock().map_err(|_| BrokerFault::Unavailable)?;
    let mut statement = connection
        .prepare("SELECT access_mask,trustee_sid FROM window_object_ace_ownership WHERE object_kind=?1 AND parent_station_name=?2 AND object_name=?3 AND identity_state='resolved' AND ownership_state='pending'")
        .map_err(map_journal_sqlite_error)?;
    let rows = statement
        .query_map(
            params![
                key.object_kind.as_journal_name(),
                key.parent_station_name,
                key.object_name
            ],
            |row| {
                Ok(CurrentAceTuple {
                    access_mask: row.get(0)?,
                    trustee_sid: row.get(1)?,
                })
            },
        )
        .map_err(map_journal_sqlite_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_journal_sqlite_error)?;
    if rows.iter().any(|row| !tracked_tuples.contains(row)) {
        return Err(BrokerFault::Denied);
    }
    Ok(())
}

fn unique_exact_ace_index(
    dacl: *mut ACL,
    tuple: &CurrentAceTuple,
) -> Result<Option<u32>, BrokerFault> {
    let mut info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    if dacl.is_null()
        || unsafe { IsValidAcl(dacl) } == 0
        || unsafe {
            GetAclInformation(
                dacl,
                (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        } == 0
        || info.AceCount > 4096
    {
        return Err(BrokerFault::Denied);
    }
    let mut found = None;
    for index in 0..info.AceCount {
        let mut raw = null_mut();
        if unsafe { GetAce(dacl, index, &mut raw) } == 0 || raw.is_null() {
            return Err(BrokerFault::Denied);
        }
        if ace_matches_exact(raw, &tuple.trustee_sid, tuple.access_mask, 0)?
            && found.replace(index).is_some()
        {
            return Err(BrokerFault::Denied);
        }
    }
    Ok(found)
}

fn mark_tracked_ace_rows_cleanup_pending(
    journal: &Arc<Mutex<Connection>>,
    key: &CurrentAceObjectKey,
    tracked_tuples: &BTreeSet<CurrentAceTuple>,
    baseline: &WindowObjectMetadata,
    dacl: *mut ACL,
) -> Result<(Vec<CurrentAceTuple>, BTreeSet<u32>), BrokerFault> {
    let mut connection = journal.lock().map_err(|_| BrokerFault::Unavailable)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_journal_sqlite_error)?;
    let mut cleanup_rows = Vec::new();
    let mut removed_indices = BTreeSet::new();
    for tuple in tracked_tuples {
        let row = transaction
            .query_row(
                "SELECT owner_sid,group_sid,baseline_dacl_sha256,ownership_state FROM window_object_ace_ownership WHERE object_kind=?1 AND parent_station_name=?2 AND object_name=?3 AND identity_state='resolved' AND ace_type=0 AND ace_flags=0 AND access_mask=?4 AND trustee_sid=?5",
                params![key.object_kind.as_journal_name(),key.parent_station_name,key.object_name,tuple.access_mask as i64,tuple.trustee_sid],
                |row| Ok((row.get::<_, Vec<u8>>(0)?,row.get::<_, Vec<u8>>(1)?,row.get::<_, Vec<u8>>(2)?,row.get::<_, String>(3)?)),
            )
            .optional()
            .map_err(map_journal_sqlite_error)?;
        let Some((owner, group, baseline_hash, state)) = row else {
            continue;
        };
        if owner != baseline.owner_sid
            || group != baseline.group_sid
            || baseline_hash.as_slice() != baseline.dacl_hash
            || state != "installed"
        {
            return Err(BrokerFault::Denied);
        }
        let Some(index) = unique_exact_ace_index(dacl, tuple)? else {
            return Err(BrokerFault::Denied);
        };
        if !removed_indices.insert(index) {
            return Err(BrokerFault::Denied);
        }
        let changed = transaction
            .execute(
                "UPDATE window_object_ace_ownership SET ownership_state='cleanup_pending' WHERE object_kind=?1 AND parent_station_name=?2 AND object_name=?3 AND identity_state='resolved' AND ace_type=0 AND ace_flags=0 AND access_mask=?4 AND trustee_sid=?5 AND ownership_state='installed'",
                params![key.object_kind.as_journal_name(),key.parent_station_name,key.object_name,tuple.access_mask as i64,tuple.trustee_sid],
            )
            .map_err(map_journal_sqlite_error)?;
        if changed != 1 {
            return Err(BrokerFault::Unavailable);
        }
        cleanup_rows.push(tuple.clone());
    }
    transaction.commit().map_err(map_journal_sqlite_error)?;
    Ok((cleanup_rows, removed_indices))
}

fn verify_dacl_after_current_manager_cleanup(
    journal: &Arc<Mutex<Connection>>,
    key: &CurrentAceObjectKey,
    tracked_tuples: &BTreeSet<CurrentAceTuple>,
    cleanup_rows: &[CurrentAceTuple],
    dacl: *mut ACL,
    metadata: &WindowObjectMetadata,
    baseline: &WindowObjectMetadata,
) -> Result<(), BrokerFault> {
    if metadata.owner_sid != baseline.owner_sid
        || metadata.group_sid != baseline.group_sid
        || tracked_tuples.is_empty()
    {
        return Err(BrokerFault::Denied);
    }
    let connection = journal.lock().map_err(|_| BrokerFault::Unavailable)?;
    let mut statement = connection
        .prepare("SELECT ace_flags,access_mask,trustee_sid,owner_sid,group_sid,baseline_dacl_sha256,ownership_state FROM window_object_ace_ownership WHERE object_kind=?1 AND parent_station_name=?2 AND object_name=?3 AND identity_state='resolved' ORDER BY ace_flags,access_mask,trustee_sid")
        .map_err(map_journal_sqlite_error)?;
    let rows = statement
        .query_map(
            params![
                key.object_kind.as_journal_name(),
                key.parent_station_name,
                key.object_name
            ],
            |row| {
                Ok((
                    row.get::<_, u8>(0)?,
                    row.get::<_, u32>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                    row.get::<_, String>(6)?,
                ))
            },
        )
        .map_err(map_journal_sqlite_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_journal_sqlite_error)?;
    let mut expected_baseline: Option<[u8; 32]> = None;
    let mut remaining_indices = BTreeSet::new();
    let mut cleanup_pending_seen = BTreeSet::new();
    for (flags, mask, sid, owner, group, baseline_hash, state) in &rows {
        if *flags != 0
            || !matches!(state.as_str(), "installed" | "cleanup_pending")
            || *owner != baseline.owner_sid
            || *group != baseline.group_sid
            || baseline_hash.len() != 32
        {
            return Err(BrokerFault::Denied);
        }
        let baseline_hash: [u8; 32] = baseline_hash
            .as_slice()
            .try_into()
            .map_err(|_| BrokerFault::Denied)?;
        if expected_baseline.is_some_and(|expected| expected != baseline_hash) {
            return Err(BrokerFault::Denied);
        }
        expected_baseline.get_or_insert(baseline_hash);
        let tuple = CurrentAceTuple {
            access_mask: *mask,
            trustee_sid: sid.clone(),
        };
        let found = unique_exact_ace_index(dacl, &tuple)?;
        match (state.as_str(), found) {
            ("installed", Some(index)) => {
                remaining_indices.insert(index);
            }
            ("installed", None) => return Err(BrokerFault::Denied),
            ("cleanup_pending", None) if tracked_tuples.contains(&tuple) => {
                cleanup_pending_seen.insert(tuple);
            }
            // A cleanup-pending tuple may only be absent after this manager's
            // DACL mutation. An untracked pending-cleanup row is never claimed.
            _ => return Err(BrokerFault::Denied),
        }
    }
    let cleanup_set = cleanup_rows.iter().cloned().collect::<BTreeSet<_>>();
    if cleanup_pending_seen != cleanup_set {
        return Err(BrokerFault::Denied);
    }
    let normalized = build_dacl_without_ace_indices(dacl, &remaining_indices)?;
    if sha256_acl(normalized.as_ptr().cast_mut().cast())?
        != expected_baseline.unwrap_or(baseline.dacl_hash)
        || (rows.is_empty() && sha256_acl(dacl)? != baseline.dacl_hash)
    {
        return Err(BrokerFault::Denied);
    }
    Ok(())
}

fn delete_current_cleanup_pending_rows(
    journal: &Arc<Mutex<Connection>>,
    key: &CurrentAceObjectKey,
    cleanup_rows: &[CurrentAceTuple],
) -> Result<(), BrokerFault> {
    let mut connection = journal.lock().map_err(|_| BrokerFault::Unavailable)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_journal_sqlite_error)?;
    for tuple in cleanup_rows {
        let changed = transaction
            .execute(
                "DELETE FROM window_object_ace_ownership WHERE object_kind=?1 AND parent_station_name=?2 AND object_name=?3 AND identity_state='resolved' AND ace_type=0 AND ace_flags=0 AND access_mask=?4 AND trustee_sid=?5 AND ownership_state='cleanup_pending'",
                params![key.object_kind.as_journal_name(),key.parent_station_name,key.object_name,tuple.access_mask as i64,tuple.trustee_sid],
            )
            .map_err(map_journal_sqlite_error)?;
        if changed != 1 {
            return Err(BrokerFault::Unavailable);
        }
    }
    transaction.commit().map_err(map_journal_sqlite_error)
}

#[derive(Clone, Copy)]
enum PendingAceReconciliation {
    Absent,
    Installed,
}

fn ace_matches_exact(
    raw: *mut core::ffi::c_void,
    sid: &[u8],
    mask: u32,
    flags: u8,
) -> Result<bool, BrokerFault> {
    if raw.is_null() {
        return Err(BrokerFault::Denied);
    }
    let header = unsafe { &*raw.cast::<ACE_HEADER>() };
    if header.AceType != 0
        || header.AceFlags != flags
        || usize::from(header.AceSize) < std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart) + 8
    {
        return Ok(false);
    }
    let ace = unsafe { &*raw.cast::<ACCESS_ALLOWED_ACE>() };
    let actual_sid = (&ace.SidStart as *const u32).cast_mut().cast();
    if unsafe { IsValidSid(actual_sid) } == 0 {
        return Err(BrokerFault::Denied);
    }
    let sid_len = unsafe { GetLengthSid(actual_sid) } as usize;
    if sid_len == 0
        || std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart) + sid_len
            > usize::from(header.AceSize)
    {
        return Err(BrokerFault::Denied);
    }
    Ok(ace.Mask == mask && copied_sid(actual_sid)? == sid)
}

fn build_dacl_without_ace_indices(
    source: *mut ACL,
    removed: &BTreeSet<u32>,
) -> Result<Vec<u64>, BrokerFault> {
    let mut info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    if unsafe {
        GetAclInformation(
            source,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
        || info.AceCount > 4096
    {
        return Err(BrokerFault::Denied);
    }
    let revision = unsafe { (*source).AclRevision };
    let mut storage = vec![
        0u64;
        usize::try_from(info.AclBytesInUse)
            .map_err(|_| BrokerFault::Denied)?
            .div_ceil(size_of::<u64>())
    ];
    let destination = storage.as_mut_ptr().cast::<ACL>();
    if unsafe { InitializeAcl(destination, info.AclBytesInUse, u32::from(revision)) } == 0 {
        return Err(BrokerFault::Unavailable);
    }
    let mut out_index = 0;
    for index in 0..info.AceCount {
        if removed.contains(&index) {
            continue;
        }
        let mut ace = null_mut();
        if unsafe { GetAce(source, index, &mut ace) } == 0 || ace.is_null() {
            return Err(BrokerFault::Denied);
        }
        let header = unsafe { &*ace.cast::<ACE_HEADER>() };
        if unsafe {
            AddAce(
                destination,
                u32::from(revision),
                out_index,
                ace,
                u32::from(header.AceSize),
            )
        } == 0
        {
            return Err(BrokerFault::Unavailable);
        }
        out_index += 1;
    }
    if unsafe { IsValidAcl(destination) } == 0 {
        return Err(BrokerFault::Denied);
    }
    Ok(storage)
}

fn persist_pending_ace(
    journal: &Arc<Mutex<Connection>>,
    object_kind: &str,
    parent_station_name: &str,
    object_name: &str,
    trustee_sid: &[u8],
    access_mask: u32,
    metadata: &WindowObjectMetadata,
) -> Result<(), BrokerFault> {
    let mut connection = journal.lock().map_err(|_| BrokerFault::Unavailable)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_journal_sqlite_error)?;
    transaction
        .execute(
            "INSERT INTO window_object_ace_ownership(object_kind,object_name,parent_station_name,identity_state,ace_type,ace_flags,access_mask,trustee_sid,owner_sid,group_sid,baseline_dacl_sha256,ownership_state) VALUES(?1,?3,?2,'resolved',0,0,?4,?5,?6,?7,?8,'pending')",
            params![object_kind, parent_station_name, object_name, access_mask as i64, trustee_sid, metadata.owner_sid, metadata.group_sid, metadata.dacl_hash.as_slice()],
        )
        .map_err(map_journal_sqlite_error)?;
    transaction.commit().map_err(map_journal_sqlite_error)
}

#[cfg(debug_assertions)]
fn inject_ace_journal_crash(
    configured: Option<AceJournalCrashPoint>,
    requested: AceJournalCrashPoint,
    object_kind: &str,
    observe: &mut impl FnMut(&str),
) {
    if object_kind == "window_station" && configured == Some(requested) {
        observe("process:create:window-station:ace-journal:crash-injected");
        // This setting is accepted only by debug service configurations and
        // exists solely to exercise native SCM crash recovery at durable cuts.
        std::process::abort();
    }
}

#[cfg(test)]
fn set_ace_installed(
    journal: &Arc<Mutex<Connection>>,
    object_kind: &str,
    parent_station_name: &str,
    object_name: &str,
    trustee_sid: &[u8],
    access_mask: u32,
) -> Result<(), BrokerFault> {
    let connection = journal.lock().map_err(|_| BrokerFault::Unavailable)?;
    let changed = connection
        .execute(
            "UPDATE window_object_ace_ownership SET ownership_state='installed' WHERE object_kind=?1 AND parent_station_name=?2 AND object_name=?3 AND identity_state='resolved' AND ace_type=0 AND ace_flags=0 AND access_mask=?4 AND trustee_sid=?5 AND ownership_state='pending'",
            params![object_kind, parent_station_name, object_name, access_mask as i64, trustee_sid],
        )
        .map_err(map_journal_sqlite_error)?;
    if changed != 1 {
        return Err(BrokerFault::Unavailable);
    }
    Ok(())
}

fn grant_exact_journaled_allow_ace(
    object: HANDLE,
    label: &str,
    object_kind: &str,
    parent_station_name: &str,
    object_name: &[u16],
    metadata: &WindowObjectMetadata,
    trustee_sid: &[u8],
    access_mask: u32,
    journal: Option<&Arc<Mutex<Connection>>>,
    retained_handle: Arc<UserObjectHandle>,
    parent_station_handle: Option<Arc<UserObjectHandle>>,
    current_ace_ownership: &Arc<Mutex<CurrentManagerAceOwnership>>,
    current_object_key: &CurrentAceObjectKey,
    #[cfg(debug_assertions)] crash_point: Option<AceJournalCrashPoint>,
    observe: &mut impl FnMut(&str),
) -> Result<(), BrokerFault> {
    if unsafe { IsValidSid(trustee_sid.as_ptr().cast_mut().cast()) } == 0 {
        return Err(BrokerFault::Denied);
    }
    let name = String::from_utf16(object_name).map_err(|_| BrokerFault::Denied)?;
    observe(&format!(
        "process:create:{label}:ace-journal-verify:object={name}"
    ));
    let (current_descriptor, dacl, current_metadata) =
        get_user_object_security_descriptor(object, label)?;
    if current_metadata.owner_sid != metadata.owner_sid
        || current_metadata.group_sid != metadata.group_sid
    {
        observe(&format!(
            "process:create:{label}:ace-journal:object-identity-mismatch"
        ));
        return Err(BrokerFault::Denied);
    }
    if let Some(journal) = journal {
        for reconciliation in verify_dacl_is_baseline_plus_installed_aces(
            journal,
            object_kind,
            parent_station_name,
            &name,
            dacl,
            metadata,
        )? {
            let outcome = match reconciliation {
                PendingAceReconciliation::Absent => "reconciled-pending-absent",
                PendingAceReconciliation::Installed => "reconciled-pending-installed",
            };
            observe(&format!(
                "process:create:{label}:ace-journal={outcome}:object={name}"
            ));
        }
    }
    if dacl_has_exact_allow(dacl, trustee_sid, access_mask, 0)? {
        // An existing ACE needs no write. In particular, leave any matching
        // unresolved legacy row untouched rather than claiming its identity.
        if let Some(journal) = journal {
            if let Some((state, owner, group, _baseline)) = journaled_ace_state(
                journal,
                object_kind,
                parent_station_name,
                &name,
                trustee_sid,
                access_mask,
            )? {
                if owner != metadata.owner_sid
                    || group != metadata.group_sid
                    || state != "installed"
                {
                    return Err(BrokerFault::Denied);
                }
            }
        }
        return Ok(());
    }
    let journal = journal.ok_or(BrokerFault::Unavailable)?;
    match guard_legacy_unresolved_desktop_ace_write(
        journal,
        object_kind,
        &name,
        trustee_sid,
        access_mask,
    ) {
        Ok(()) => {}
        Err(BrokerFault::Denied) => {
            observe(&format!(
                "process:create:{label}:ace-journal:legacy-desktop-ownership-unresolved:object={name}"
            ));
            return Err(BrokerFault::Denied);
        }
        Err(error) => return Err(error),
    }
    match journaled_ace_state(
        journal,
        object_kind,
        parent_station_name,
        &name,
        trustee_sid,
        access_mask,
    )? {
        Some((state, owner, group, baseline)) => {
            if owner != metadata.owner_sid || group != metadata.group_sid {
                observe(&format!(
                    "process:create:{label}:ace-journal:object-identity-mismatch"
                ));
                return Err(BrokerFault::Denied);
            }
            if state != "pending" || baseline.len() != 32 {
                observe(&format!(
                    "process:create:{label}:ace-journal:ambiguous-pending-state"
                ));
                return Err(BrokerFault::Denied);
            }
            // A pending row cannot prove whether an interrupted write changed
            // the DACL. Leave it for explicit recovery rather than guessing.
            return Err(BrokerFault::Denied);
        }
        None => {
            persist_pending_ace(
                journal,
                object_kind,
                parent_station_name,
                &name,
                trustee_sid,
                access_mask,
                metadata,
            )?;
            let mut ownership = current_ace_ownership
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            ownership.record_newly_journaled_ace(
                current_object_key.clone(),
                retained_handle,
                parent_station_handle,
                CurrentAceTuple {
                    access_mask,
                    trustee_sid: trustee_sid.to_vec(),
                },
            );
            observe(&format!(
                "process:create:{label}:ace-journal=pending:object={name}"
            ));
            #[cfg(debug_assertions)]
            inject_ace_journal_crash(
                crash_point,
                AceJournalCrashPoint::PendingPersisted,
                object_kind,
                observe,
            );
        }
    }

    let mut new_dacl_storage = build_dacl_with_distinct_allow_ace(dacl, trustee_sid, access_mask)?;
    let new_dacl = new_dacl_storage.as_mut_ptr().cast::<ACL>();
    let absolute = absolute_security_descriptor(current_descriptor.0, label)?;
    if unsafe { SetSecurityDescriptorDacl(absolute.descriptor(), 1, new_dacl, 0) } == 0 {
        observe(&format!(
            "process:create:{label}:ace-dacl-build:error={}",
            unsafe { GetLastError() }
        ));
        return Err(BrokerFault::Unavailable);
    }
    let requested = DACL_SECURITY_INFORMATION;
    // Windows exposes no compare-and-swap DACL update. An external writer can
    // race this read/modify/write; service-local launches are serialized, and
    // the full readback verifier below detects a resulting mismatch, but a
    // concurrent external update can still be overwritten by this call.
    if unsafe { SetUserObjectSecurity(object, &requested, absolute.descriptor()) } == 0 {
        let error = unsafe { GetLastError() };
        observe(&format!(
            "process:create:{label}:ace-dacl-write:error={error}"
        ));
        return Err(map_win32_error(error));
    }
    let (_descriptor, readback, readback_metadata) =
        get_user_object_security_descriptor(object, label)?;
    if readback_metadata.owner_sid != metadata.owner_sid
        || readback_metadata.group_sid != metadata.group_sid
        || !dacl_has_exact_allow(readback, trustee_sid, access_mask, 0)?
    {
        observe(&format!("process:create:{label}:ace-readback=invalid"));
        return Err(BrokerFault::Denied);
    }
    observe(&format!("process:create:{label}:ace-readback=passed"));
    #[cfg(debug_assertions)]
    inject_ace_journal_crash(
        crash_point,
        AceJournalCrashPoint::DaclWritten,
        object_kind,
        observe,
    );
    verify_dacl_is_baseline_plus_installed_aces(
        journal,
        object_kind,
        parent_station_name,
        &name,
        readback,
        metadata,
    )?;
    observe(&format!("process:create:{label}:ace-journal=installed"));
    Ok(())
}

fn build_dacl_with_distinct_allow_ace(
    source: *mut ACL,
    trustee_sid: &[u8],
    access_mask: u32,
) -> Result<Vec<u64>, BrokerFault> {
    if source.is_null()
        || unsafe { IsValidAcl(source) } == 0
        || unsafe { IsValidSid(trustee_sid.as_ptr().cast_mut().cast()) } == 0
    {
        return Err(BrokerFault::Denied);
    }
    let mut information = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    if unsafe {
        GetAclInformation(
            source,
            (&mut information as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
        || information.AceCount > 4096
    {
        return Err(BrokerFault::Denied);
    }
    let revision = unsafe { (*source).AclRevision };
    if u32::from(revision) < ACL_REVISION {
        return Err(BrokerFault::Denied);
    }
    let ace_size = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart)
        .checked_add(unsafe { GetLengthSid(trustee_sid.as_ptr().cast_mut().cast()) as usize })
        .ok_or(BrokerFault::Denied)?;
    let required = usize::try_from(information.AclBytesInUse)
        .map_err(|_| BrokerFault::Unavailable)?
        .checked_add(ace_size)
        .filter(|size| *size <= u16::MAX as usize)
        .ok_or(BrokerFault::Unavailable)?;
    let mut storage = vec![0u64; required.div_ceil(size_of::<u64>())];
    let destination = storage.as_mut_ptr().cast::<ACL>();
    if unsafe { InitializeAcl(destination, required as u32, u32::from(revision)) } == 0 {
        return Err(BrokerFault::Unavailable);
    }
    for index in 0..information.AceCount {
        let mut ace = null_mut();
        if unsafe { GetAce(source, index, &mut ace) } == 0 || ace.is_null() {
            return Err(BrokerFault::Denied);
        }
        let header = unsafe { &*ace.cast::<ACE_HEADER>() };
        if unsafe {
            AddAce(
                destination,
                u32::from(revision),
                index,
                ace,
                u32::from(header.AceSize),
            )
        } == 0
        {
            return Err(BrokerFault::Unavailable);
        }
    }
    if unsafe {
        AddAccessAllowedAceEx(
            destination,
            u32::from(revision),
            0,
            access_mask,
            trustee_sid.as_ptr().cast_mut().cast(),
        )
    } == 0
        || unsafe { IsValidAcl(destination) } == 0
    {
        return Err(BrokerFault::Unavailable);
    }
    Ok(storage)
}

fn get_user_object_security_descriptor(
    object: HANDLE,
    label: &str,
) -> Result<(LocalSecurityDescriptor, *mut ACL, WindowObjectMetadata), BrokerFault> {
    let mut owner = null_mut();
    let mut group = null_mut();
    let mut dacl = null_mut();
    let mut descriptor = null_mut();
    let status = unsafe {
        GetSecurityInfo(
            object,
            SE_WINDOW_OBJECT as u32,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            &mut group,
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 || descriptor.is_null() || dacl.is_null() || unsafe { IsValidAcl(dacl) } == 0 {
        if !descriptor.is_null() {
            unsafe { LocalFree(descriptor) };
        }
        return Err(map_win32_error(status));
    }
    let mut present = 0;
    let mut descriptor_dacl = null_mut();
    let mut defaulted = 0;
    if unsafe {
        GetSecurityDescriptorDacl(
            descriptor,
            &mut present,
            &mut descriptor_dacl,
            &mut defaulted,
        )
    } == 0
        || present == 0
        || descriptor_dacl.is_null()
        || unsafe { IsValidAcl(descriptor_dacl) } == 0
    {
        unsafe { LocalFree(descriptor) };
        return Err(BrokerFault::Denied);
    }
    let _ = label;
    let owner_sid = if owner.is_null() || unsafe { IsValidSid(owner) } == 0 {
        unsafe { LocalFree(descriptor) };
        return Err(BrokerFault::Denied);
    } else {
        match copied_sid(owner) {
            Ok(sid) => sid,
            Err(error) => {
                unsafe { LocalFree(descriptor) };
                return Err(error);
            }
        }
    };
    let group_sid = if group.is_null() || unsafe { IsValidSid(group) } == 0 {
        unsafe { LocalFree(descriptor) };
        return Err(BrokerFault::Denied);
    } else {
        match copied_sid(group) {
            Ok(sid) => sid,
            Err(error) => {
                unsafe { LocalFree(descriptor) };
                return Err(error);
            }
        }
    };
    let dacl_hash = match sha256_acl(dacl) {
        Ok(hash) => hash,
        Err(error) => {
            unsafe { LocalFree(descriptor) };
            return Err(error);
        }
    };
    Ok((
        LocalSecurityDescriptor(descriptor),
        dacl,
        WindowObjectMetadata {
            owner_sid,
            group_sid,
            dacl_hash,
        },
    ))
}

fn dacl_has_exact_allow(
    dacl: *mut ACL,
    expected_sid: &[u8],
    exact_mask: u32,
    exact_flags: u8,
) -> Result<bool, BrokerFault> {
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
        || information.AceCount > 4096
    {
        return Err(BrokerFault::Denied);
    }
    for index in 0..information.AceCount {
        let mut raw_ace = null_mut();
        if unsafe { GetAce(dacl, index, &mut raw_ace) } == 0 || raw_ace.is_null() {
            return Err(BrokerFault::Denied);
        }
        let header = unsafe { &*raw_ace.cast::<ACE_HEADER>() };
        if header.AceType != 0
            || usize::from(header.AceSize) < std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart) + 8
        {
            continue;
        }
        let ace = unsafe { &*raw_ace.cast::<ACCESS_ALLOWED_ACE>() };
        let sid = (&ace.SidStart as *const u32)
            .cast_mut()
            .cast::<core::ffi::c_void>();
        if unsafe { IsValidSid(sid) } == 0 {
            return Err(BrokerFault::Denied);
        }
        let sid_len = unsafe { GetLengthSid(sid) } as usize;
        if sid_len == 0
            || std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart) + sid_len
                > usize::from(header.AceSize)
        {
            return Err(BrokerFault::Denied);
        }
        if header.AceFlags == exact_flags
            && ace.Mask == exact_mask
            && copied_sid(sid)? == expected_sid
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn token_user_sid(token: HANDLE) -> Result<Vec<u8>, BrokerFault> {
    let information = token_information(token, TokenUser)?;
    if information.byte_len < size_of::<TOKEN_USER>() {
        return Err(BrokerFault::Denied);
    }
    let user = unsafe { &*information.words.as_ptr().cast::<TOKEN_USER>() };
    if user.User.Sid.is_null() || unsafe { IsValidSid(user.User.Sid) } == 0 {
        return Err(BrokerFault::Denied);
    }
    copied_sid(user.User.Sid)
}

fn open_current_impersonation_token() -> Result<OwnedHandle, BrokerFault> {
    let mut primary = null_mut();
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_DUPLICATE,
            &mut primary,
        )
    } == 0
        || primary.is_null()
    {
        return Err(win32_failure("OpenProcessToken(window object ACL update)"));
    }
    let primary = OwnedHandle(primary);
    let mut impersonation = null_mut();
    if unsafe { DuplicateToken(primary.0, SecurityImpersonation, &mut impersonation) } == 0
        || impersonation.is_null()
    {
        return Err(win32_failure("DuplicateToken(window object ACL update)"));
    }
    Ok(OwnedHandle(impersonation))
}

struct LocalSecurityDescriptor(*mut core::ffi::c_void);

impl Drop for LocalSecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { LocalFree(self.0) };
        }
    }
}

fn new_workload_job_name() -> Result<String, BrokerFault> {
    let mut random = [0u8; 16];
    if unsafe {
        BCryptGenRandom(
            null_mut(),
            random.as_mut_ptr(),
            random.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } != 0
    {
        return Err(BrokerFault::Unavailable);
    }
    let suffix = random
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    // Hex only: this name is safe to retain in SQLite and embed in traces.
    Ok(format!("OzmaOS-Workload-{suffix}"))
}

fn current_user_sid_string() -> Result<String, BrokerFault> {
    let token = open_current_impersonation_token()?;
    let sid = token_user_sid(token.0)?;
    let mut sid_text = null_mut();
    if unsafe { ConvertSidToStringSidW(sid.as_ptr().cast_mut().cast(), &mut sid_text) } == 0
        || sid_text.is_null()
    {
        return Err(last_error());
    }
    let mut length = 0usize;
    while unsafe { *sid_text.add(length) } != 0 {
        length = length.checked_add(1).ok_or(BrokerFault::Unavailable)?;
        if length > 256 {
            unsafe { LocalFree(sid_text.cast()) };
            return Err(BrokerFault::Unavailable);
        }
    }
    let value = String::from_utf16(unsafe { std::slice::from_raw_parts(sid_text, length) })
        .map_err(|_| BrokerFault::Unavailable);
    unsafe { LocalFree(sid_text.cast()) };
    value
}

fn current_process_user_sid() -> Result<Vec<u8>, BrokerFault> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
        || token.is_null()
    {
        return Err(last_error());
    }
    let token = OwnedHandle(token);
    token_user_sid(token.0)
}

fn workload_job_security_descriptor(
    root: &TrustedLaunchRoot,
) -> Result<LocalSecurityDescriptor, BrokerFault> {
    let service_sid = current_user_sid_string()?;
    let keeper_sid = root.workload_token.as_ref().map(|token| token.keeper_sid);
    // A LocalService process cannot assign SYSTEM as the object owner. Make
    // the running service account the owner and retain SYSTEM plus that same
    // account as the only principals granted access.
    let keeper_ace = keeper_sid
        .map(|sid| format!("(A;;0x{JOB_OBJECT_SYNCHRONIZE_ACCESS:08x};;;{sid})"))
        .unwrap_or_default();
    let sddl = format!("O:{service_sid}G:{service_sid}D:P(A;;0x{JOB_OBJECT_ALL_ACCESS_MASK:08x};;;SY)(A;;0x{JOB_OBJECT_ALL_ACCESS_MASK:08x};;;{service_sid}){keeper_ace}(A;;0x{JOB_OBJECT_SYNCHRONIZE_ACCESS:08x};;;OW)");
    let wide = sddl.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    let mut descriptor = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
        || descriptor.is_null()
    {
        return Err(last_error());
    }
    let descriptor = LocalSecurityDescriptor(descriptor);
    if let (Some(keeper_sid), Some(token)) = (keeper_sid.as_ref(), root.workload_token.as_ref()) {
        verify_job_dacl(descriptor.0, keeper_sid, &token_user_sid(token.handle())?)?;
    }
    let Some(token) = root.workload_token.as_ref() else {
        // Unit tests may exercise the inherited-token control path against a
        // protected fixture root. Production roots must carry a restricted
        // workload token before a named Job Object can be launched.
        if !cfg!(test) && !root.test_acl_bypass() {
            return Err(BrokerFault::Denied);
        }
        return Ok(descriptor);
    };
    let absolute = absolute_security_descriptor(descriptor.0, "workload Job Object")?;
    let mapping = GENERIC_MAPPING {
        GenericRead: 0x0002_0004,
        GenericWrite: 0x0002_000b,
        GenericExecute: 0x0012_0000,
        GenericAll: JOB_OBJECT_ALL_ACCESS_MASK,
    };
    let workload_access_token = duplicate_token_for_access_check(token.handle())?;
    check_access_denied(
        absolute.descriptor(),
        workload_access_token.0,
        &mapping,
        JOB_OBJECT_ALL_ACCESS_MASK,
        "restricted workload Job Object access",
    )?;
    // The workload token must not receive synchronize through its retained
    // service owner SID; only the distinct keeper restricting SID receives
    // this access.
    check_access_denied(
        absolute.descriptor(),
        workload_access_token.0,
        &mapping,
        JOB_OBJECT_SYNCHRONIZE_ACCESS,
        "restricted workload Job Object synchronize access",
    )?;
    let keeper = root.job_keeper_token()?;
    let keeper_access_token = duplicate_token_for_access_check(keeper.token.0)?;
    check_access_granted(
        absolute.descriptor(),
        keeper_access_token.0,
        &mapping,
        JOB_OBJECT_SYNCHRONIZE_ACCESS,
        "job keeper synchronize access",
    )?;
    check_access_denied(
        absolute.descriptor(),
        keeper_access_token.0,
        &mapping,
        JOB_OBJECT_QUERY_ACCESS | JOB_OBJECT_TERMINATE_ACCESS | JOB_OBJECT_SET_ATTRIBUTES_ACCESS,
        "job keeper management access",
    )?;
    // Keep the self-relative descriptor alive through CreateJobObjectW; the
    // absolute conversion is only needed for the fail-closed AccessCheck.
    Ok(descriptor)
}

fn verify_job_dacl(
    descriptor: *mut core::ffi::c_void,
    keeper: &WorkloadKeeperSid,
    service: &[u8],
) -> Result<(), BrokerFault> {
    let mut present = 0;
    let mut dacl = null_mut();
    let mut defaulted = 0;
    if unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) }
        == 0
        || present == 0
        || dacl.is_null()
        || unsafe { IsValidAcl(dacl) } == 0
    {
        return Err(BrokerFault::Denied);
    }
    let mut info: ACL_SIZE_INFORMATION = unsafe { zeroed() };
    if unsafe {
        GetAclInformation(
            dacl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
        || info.AceCount != 4
    {
        return Err(BrokerFault::Denied);
    }
    let system = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    let expected = [
        (system.as_slice(), JOB_OBJECT_ALL_ACCESS_MASK),
        (service, JOB_OBJECT_ALL_ACCESS_MASK),
        (keeper.as_bytes(), JOB_OBJECT_SYNCHRONIZE_ACCESS),
        (OWNER_RIGHTS_SID.as_slice(), JOB_OBJECT_SYNCHRONIZE_ACCESS),
    ];
    for (index, (sid, mask)) in expected.iter().enumerate() {
        let mut ace = null_mut();
        if unsafe { GetAce(dacl, index as u32, &mut ace) } == 0 || ace.is_null() {
            return Err(BrokerFault::Denied);
        }
        let header = unsafe { &*ace.cast::<ACE_HEADER>() };
        if header.AceType != 0 {
            return Err(BrokerFault::Denied);
        }
        let allowed = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
        let sid_ptr = unsafe {
            ace.cast::<u8>()
                .add(std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart))
                .cast()
        };
        if allowed.Mask != *mask || copied_sid(sid_ptr)? != *sid {
            return Err(BrokerFault::Denied);
        }
    }
    Ok(())
}

fn observe_user_object_process_access(
    object: HANDLE,
    label: &str,
    generic_all_mapping: u32,
    target_primary_token: HANDLE,
    expected_restricting_sid: &WorkloadRestrictingSid,
    observe: &mut impl FnMut(&str),
) -> bool {
    let mut owner = null_mut();
    let mut group = null_mut();
    let mut dacl = null_mut();
    let mut descriptor = null_mut();
    let status = unsafe {
        GetSecurityInfo(
            object,
            SE_WINDOW_OBJECT as u32,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            &mut group,
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 || descriptor.is_null() {
        observe(&format!(
            "process:create:{label}:security-descriptor:error={status}"
        ));
        if !descriptor.is_null() {
            unsafe { LocalFree(descriptor) };
        }
        return false;
    }
    struct Descriptor(*mut core::ffi::c_void);
    impl Drop for Descriptor {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }
    let _descriptor = Descriptor(descriptor);
    let absolute = match absolute_security_descriptor(descriptor, label) {
        Ok(absolute) => absolute,
        Err(error) => {
            observe(&format!(
                "process:create:{label}:absolute-descriptor:error={error:?}"
            ));
            return false;
        }
    };
    let mut caller_primary = null_mut();
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_DUPLICATE,
            &mut caller_primary,
        )
    } == 0
        || caller_primary.is_null()
    {
        observe(&format!("process:create:{label}:caller-token:unavailable"));
        return false;
    }
    let caller_primary = OwnedHandle(caller_primary);
    let mut caller_impersonation = null_mut();
    if unsafe {
        DuplicateToken(
            caller_primary.0,
            SecurityImpersonation,
            &mut caller_impersonation,
        )
    } == 0
        || caller_impersonation.is_null()
    {
        observe(&format!(
            "process:create:{label}:caller-impersonation-token:unavailable"
        ));
        return false;
    }
    let caller_impersonation = OwnedHandle(caller_impersonation);
    let target_token = match validate_launch_token(
        target_primary_token,
        Some(expected_restricting_sid),
        &mut |_| {},
    ) {
        Ok(token) => token,
        Err(error) => {
            observe(&format!(
                "process:create:{label}:target-impersonation-token:error={error:?}"
            ));
            return false;
        }
    };
    let mapping = GENERIC_MAPPING {
        GenericRead: 0,
        GenericWrite: 0,
        GenericExecute: 0,
        GenericAll: generic_all_mapping,
    };
    let target_generic_all = access_check_outcome(
        absolute.descriptor(),
        target_token.0,
        &mapping,
        0x1000_0000, // GENERIC_ALL
    );
    let target_explicit_all = access_check_outcome(
        absolute.descriptor(),
        target_token.0,
        &mapping,
        generic_all_mapping,
    );
    let target_full = target_explicit_all.api_succeeded && target_explicit_all.allowed;
    let mut target_missing_rights = 0_u32;
    for shift in 0..u32::BITS {
        let right = 1_u32 << shift;
        let outcome = (generic_all_mapping & right != 0)
            .then(|| access_check_outcome(absolute.descriptor(), target_token.0, &mapping, right));
        if outcome.is_some_and(|outcome| !outcome.api_succeeded || !outcome.allowed) {
            target_missing_rights |= right;
        }
    }
    let caller_write_dac = check_access_granted(
        absolute.descriptor(),
        caller_impersonation.0,
        &mapping,
        WRITE_DAC,
        label,
    )
    .is_ok();
    observe(&format!(
        "process:create:{label}:target-generic-all=(api={},allowed={},granted={:#010x},error={}):target-explicit-all=(api={},allowed={},granted={:#010x},error={}):target-missing-rights={target_missing_rights:#010x}:deny-aces={:?}:caller-write-dac={caller_write_dac}",
        target_generic_all.api_succeeded,
        target_generic_all.allowed,
        target_generic_all.granted,
        target_generic_all.error,
        target_explicit_all.api_succeeded,
        target_explicit_all.allowed,
        target_explicit_all.granted,
        target_explicit_all.error,
        user_object_deny_ace_summary(dacl).unwrap_or_else(|error| vec![format!("error:{error:?}")])
    ));
    target_full && caller_write_dac
}

fn user_object_deny_ace_summary(dacl: *mut ACL) -> Result<Vec<String>, BrokerFault> {
    if dacl.is_null() || unsafe { IsValidAcl(dacl) } == 0 {
        return Err(BrokerFault::Denied);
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
        || information.AceCount > 4096
    {
        return Err(BrokerFault::Denied);
    }
    let mut denied = Vec::new();
    for index in 0..information.AceCount {
        let mut raw_ace = null_mut();
        if unsafe { GetAce(dacl, index, &mut raw_ace) } == 0 || raw_ace.is_null() {
            return Err(BrokerFault::Denied);
        }
        let header = unsafe { &*raw_ace.cast::<ACE_HEADER>() };
        if !matches!(header.AceType, 1 | 6) {
            continue;
        }
        if usize::from(header.AceSize) < size_of::<ACE_HEADER>() + size_of::<u32>() {
            return Err(BrokerFault::Denied);
        }
        let mask = unsafe {
            *raw_ace
                .cast::<u8>()
                .add(size_of::<ACE_HEADER>())
                .cast::<u32>()
        };
        if header.AceType == 1 {
            if usize::from(header.AceSize) < std::mem::offset_of!(ACCESS_DENIED_ACE, SidStart) + 8 {
                return Err(BrokerFault::Denied);
            }
            let ace = unsafe { &*raw_ace.cast::<ACCESS_DENIED_ACE>() };
            let sid = (&ace.SidStart as *const u32)
                .cast_mut()
                .cast::<core::ffi::c_void>();
            denied.push(format!("basic:{mask:#010x}:sid={:02x?}", copied_sid(sid)?));
        } else {
            denied.push(format!("object-type-{}:{mask:#010x}", header.AceType));
        }
    }
    Ok(denied)
}

fn token_scalar_information(token: HANDLE, class: i32) -> Option<u32> {
    let information = token_information(token, class).ok()?;
    if information.byte_len < size_of::<u32>() {
        return None;
    }
    Some(unsafe { *information.words.as_ptr().cast::<u32>() })
}

fn token_privilege_presence_enabled(
    token: HANDLE,
    luid_low: u32,
    luid_high: i32,
) -> Option<(bool, bool)> {
    let information = token_information(token, TokenPrivileges).ok()?;
    if information.byte_len < std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges) {
        return None;
    }
    let privileges = unsafe { &*information.words.as_ptr().cast::<TOKEN_PRIVILEGES>() };
    let count = privileges.PrivilegeCount as usize;
    let required = count
        .checked_mul(size_of::<LUID_AND_ATTRIBUTES>())?
        .checked_add(std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges))?;
    if required > information.byte_len {
        return None;
    }
    let privileges = unsafe { std::slice::from_raw_parts(privileges.Privileges.as_ptr(), count) };
    let privilege = privileges.iter().find(|privilege| {
        privilege.Luid.LowPart == luid_low && privilege.Luid.HighPart == luid_high
    });
    Some(match privilege {
        Some(privilege) => (
            true,
            privilege.Attributes & windows_sys::Win32::Security::SE_PRIVILEGE_ENABLED != 0,
        ),
        None => (false, false),
    })
}

struct VerifiedImage {
    _file: std::fs::File,
    _directory_handles: Vec<OwnedHandle>,
}

fn verify_image_digest(
    root: &TrustedLaunchRoot,
    launch: &NativeProcessLaunch,
    expected_digest: &str,
    #[cfg(test)] gate: Option<&TestGate>,
    observe: &mut impl FnMut(&str),
) -> Result<VerifiedImage, BrokerFault> {
    observe("root-containment:start");
    if !path_is_within_root(root.path(), &launch.image) {
        observe("root-containment:denied");
        return Err(BrokerFault::Denied);
    }
    observe("root-containment:ready");
    observe("root-policy:start");
    if let Err(error) = root.validate_for_launch() {
        observe(&format!("root-policy:error:{error:?}"));
        return Err(error);
    }
    observe("root-policy:ready");
    let image_parent = match launch.image.parent() {
        Some(parent) => parent,
        None => {
            observe("image-parent:missing");
            return Err(BrokerFault::Denied);
        }
    };
    observe("image-directories:start");
    let mut directories = match protect_directory_tree(root, image_parent) {
        Ok(directories) => directories,
        Err(error) => {
            observe(&format!("image-directories:error:{error:?}"));
            return Err(error);
        }
    };
    observe("image-directories:ready");
    if let Some(working_directory) = launch.working_directory.as_deref() {
        observe("working-directory:start");
        match protect_directory_tree(root, working_directory) {
            Ok(working_directories) => directories.extend(working_directories),
            Err(error) => {
                observe(&format!("working-directory:error:{error:?}"));
                return Err(error);
            }
        }
        observe("working-directory:ready");
    }
    observe("image-open:start");
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&launch.image)
        .map_err(|error| {
            observe(&format!("image-open:error:os={:?}", error.raw_os_error()));
            BrokerFault::Denied
        })?;
    observe("image-open:ready");
    let raw = std::os::windows::io::AsRawHandle::as_raw_handle(&file) as HANDLE;
    let mut file_info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    if unsafe { GetFileInformationByHandle(raw, &mut file_info) } == 0
        || file_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || file_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
        || !same_windows_path(&launch.image, &final_path_for_handle(raw)?)
    {
        observe("image-metadata-or-final-path:denied");
        return Err(BrokerFault::Denied);
    }
    observe("image-metadata-or-final-path:ready");
    if !root.test_acl_bypass() {
        let context = launch.image.to_string_lossy();
        observe("image-acl:start");
        let access_token = match root.access_check_token() {
            Ok(token) => token,
            Err(error) => {
                observe(&format!("image-acl:token-error:{error:?}"));
                return Err(error);
            }
        };
        if let Err(error) = validate_handle_security(
            raw,
            false,
            false,
            false,
            false,
            &context,
            access_token.0,
            &mut |stage| observe(&format!("image-acl:{stage}")),
        ) {
            observe(&format!("image-acl:error:{error:?}"));
            return Err(error);
        }
        observe("image-acl:ready");
    }
    #[cfg(test)]
    if let Some(gate) = gate {
        // Pause after opening the image and immediately before reading bytes,
        // so the responsiveness tests exercise the hashing critical path.
        gate.block();
    }
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    observe("image-hash:start");
    loop {
        let count = file.read(&mut buffer).map_err(|error| {
            observe(&format!("image-hash:error:os={:?}", error.raw_os_error()));
            BrokerFault::Denied
        })?;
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
        observe("image-hash:digest-mismatch");
        return Err(BrokerFault::Denied);
    }
    observe("image-hash:ready");
    Ok(VerifiedImage {
        _file: file,
        _directory_handles: directories,
    })
}

fn protect_directory_tree(
    root: &TrustedLaunchRoot,
    directory: &Path,
) -> Result<Vec<OwnedHandle>, BrokerFault> {
    if same_windows_path(root.path(), directory) {
        return Ok(Vec::new());
    }
    if !path_is_within_root(root.path(), directory) {
        return Err(BrokerFault::Denied);
    }
    let relative = windows_path_relative(root.path(), directory).ok_or(BrokerFault::Denied)?;
    let relative = PathBuf::from(OsString::from_wide(&relative));
    let mut current = root.path().to_path_buf();
    let mut handles = Vec::new();
    for component in relative.components() {
        if let std::path::Component::Normal(part) = component {
            current.push(part);
            let handle = open_directory_component(&current)?;
            if !root.test_acl_bypass() {
                let context = current.to_string_lossy();
                let access_token = root.access_check_token()?;
                validate_directory_handle(handle.0, true, false, true, &context, access_token.0)?;
            } else {
                let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
                if unsafe { GetFileInformationByHandle(handle.0, &mut info) } == 0
                    || info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
                    || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
                {
                    return Err(BrokerFault::Denied);
                }
            }
            if !same_windows_path(&current, &final_path_for_handle(handle.0)?) {
                return Err(BrokerFault::Denied);
            }
            handles.push(handle);
        } else {
            return Err(BrokerFault::Denied);
        }
    }
    Ok(handles)
}

fn path_is_within_root(root: &Path, candidate: &Path) -> bool {
    windows_path_relative(root, candidate).is_some()
}

fn windows_path_units(path: &Path) -> Vec<u16> {
    let mut units = path
        .as_os_str()
        .encode_wide()
        .map(|unit| {
            if unit == b'/' as u16 {
                b'\\' as u16
            } else {
                unit
            }
        })
        .collect::<Vec<_>>();
    if units.starts_with(&[b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16]) {
        units.drain(..4);
    }
    units
}

fn trim_windows_trailing_separator(mut units: Vec<u16>) -> Vec<u16> {
    while units.len() > 3 && units.last() == Some(&(b'\\' as u16)) {
        units.pop();
    }
    units
}

fn ordinal_windows_equal(left: &[u16], right: &[u16]) -> bool {
    let (Ok(left_len), Ok(right_len)) = (i32::try_from(left.len()), i32::try_from(right.len()))
    else {
        return false;
    };
    unsafe {
        CompareStringOrdinal(left.as_ptr(), left_len, right.as_ptr(), right_len, 1) == CSTR_EQUAL
    }
}

fn windows_path_relative(root: &Path, candidate: &Path) -> Option<Vec<u16>> {
    let root = trim_windows_trailing_separator(windows_path_units(root));
    let candidate = windows_path_units(candidate);
    if candidate.len() <= root.len() || !ordinal_windows_equal(&root, &candidate[..root.len()]) {
        return None;
    }
    let root_ends_with_separator = root.last() == Some(&(b'\\' as u16));
    if !root_ends_with_separator && candidate[root.len()] != b'\\' as u16 {
        return None;
    }
    let relative_start = root.len() + usize::from(!root_ends_with_separator);
    Some(candidate[relative_start..].to_vec())
}

#[cfg(test)]
pub(crate) fn configured_test_launch_root() -> Arc<TrustedLaunchRoot> {
    static ROOT: std::sync::OnceLock<Arc<TrustedLaunchRoot>> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        if let Some(path) = std::env::var_os("OZMAOS_WINDOWS_TEST_LAUNCH_ROOT") {
            return Arc::new(
                TrustedLaunchRoot::open(path).expect("validate protected Windows launch root"),
            );
        }

        // Local/Wine-only fixture fallback. Hosted Windows tests always
        // supply a SYSTEM-owned root and exercise the production ACL path.
        let source = std::env::current_exe().expect("current test executable");
        let path = std::env::temp_dir().join(format!("ozmaos-launch-test-{}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create local fixture root");
        let image = path.join(source.file_name().expect("test executable name"));
        if !image.exists() {
            std::fs::copy(&source, &image).expect("copy test executable to fixture root");
        }
        let handle = open_directory_component(&path).expect("open local fixture root");
        let final_path = final_path_for_handle(handle.0).expect("resolve local fixture root");
        assert!(same_windows_path(&path, &final_path));
        Arc::new(TrustedLaunchRoot {
            path: final_path,
            _components: vec![handle],
            workload_token: None,
            keeper_token: OnceLock::new(),
            test_only_untrusted: true,
        })
    })
    .clone()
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

fn win32_failure(_stage: &str) -> BrokerFault {
    let error = unsafe { GetLastError() };
    #[cfg(test)]
    eprintln!("{_stage} failed with Win32 error {error}");
    map_win32_error(error)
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

    pub(crate) fn trusted_fixture_root() -> Arc<TrustedLaunchRoot> {
        configured_test_launch_root()
    }

    fn test_registry(
        entries: impl IntoIterator<Item = (String, NativeProcessLaunch)>,
    ) -> NativeProcessLaunchRegistry {
        NativeProcessLaunchRegistry::with_trusted_root(trusted_fixture_root(), entries)
    }

    #[test]
    fn lost_observation_includes_failure_required_by_workload_get_contract() {
        assert_eq!(
            observe_parts(PersistedObservation::Lost, None).unwrap(),
            (
                WorkloadObservedPhase::Lost,
                Some(WorkloadFailureCode::ProcessExited)
            )
        );
    }

    #[test]
    fn workload_restricting_sid_is_stable_normalized_and_service_specific() {
        let mixed_case = WorkloadRestrictingSid::for_service_name("Ozma.Service-1").unwrap();
        let lower_case = WorkloadRestrictingSid::for_service_name("ozma.service-1").unwrap();
        let other_service = WorkloadRestrictingSid::for_service_name("ozma.service-2").unwrap();
        assert_eq!(mixed_case, lower_case);
        assert_ne!(mixed_case, other_service);
        assert_eq!(&mixed_case.0[2..8], &OZMA_WORKLOAD_SID_AUTHORITY);
        assert_eq!(
            mixed_case.to_string(),
            RestrictedWorkloadLaunchToken::restricting_sid_string_for_service("OZMA.SERVICE-1")
                .unwrap()
        );
        assert!(WorkloadRestrictingSid::for_service_name("invalid/service").is_err());
    }

    #[test]
    fn launch_root_provisioning_binds_virtual_account_and_emits_exact_policy() {
        assert!(
            validate_service_account_binding("Ozma.Service-1", r"nt service\ozma.service-1")
                .is_ok()
        );
        assert_eq!(
            validate_service_account_binding("Ozma.Service-1", r"NT SERVICE\different-service"),
            Err(BrokerFault::Denied)
        );
        assert_eq!(
            trusted_launch_root_sddl("S-1-5-80-123", "S-1-5-21-1-2-3"),
            "O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;S-1-5-80-123)(A;;0x000000a0;;;S-1-5-21-1-2-3)"
        );
    }

    #[test]
    fn launch_root_service_sid_type_matches_account_kind() {
        assert!(service_account_sid_type_is_valid(
            "OzmaExample",
            r"NT SERVICE\OzmaExample",
            SidTypeWellKnownGroup
        ));
        assert!(!service_account_sid_type_is_valid(
            "OzmaExample",
            r"NT SERVICE\OzmaExample",
            SidTypeUser
        ));
        assert!(!service_account_sid_type_is_valid(
            "OzmaExample",
            r"NT SERVICE\AnotherService",
            SidTypeWellKnownGroup
        ));
        assert!(service_account_sid_type_is_valid(
            "OzmaExample",
            r"CONTOSO\ozma-gmsa$",
            SidTypeUser
        ));
        assert!(!service_account_sid_type_is_valid(
            "OzmaExample",
            r"CONTOSO\ozma-gmsa$",
            SidTypeWellKnownGroup
        ));
    }

    #[test]
    fn launch_root_acl_verification_ignores_only_allow_ace_order() {
        let system_sid = [1u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        let admin_sid = [1u8, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
        let mut first_storage = empty_test_acl();
        let first = first_storage.as_mut_ptr().cast::<ACL>();
        assert_ne!(
            unsafe {
                AddAccessAllowedAceEx(
                    first,
                    ACL_REVISION,
                    0,
                    0x001f01ff,
                    system_sid.as_ptr().cast_mut().cast(),
                )
            },
            0
        );
        assert_ne!(
            unsafe {
                AddAccessAllowedAceEx(
                    first,
                    ACL_REVISION,
                    0,
                    0x001f01ff,
                    admin_sid.as_ptr().cast_mut().cast(),
                )
            },
            0
        );

        let mut reversed_storage = empty_test_acl();
        let reversed = reversed_storage.as_mut_ptr().cast::<ACL>();
        assert_ne!(
            unsafe {
                AddAccessAllowedAceEx(
                    reversed,
                    ACL_REVISION,
                    0,
                    0x001f01ff,
                    admin_sid.as_ptr().cast_mut().cast(),
                )
            },
            0
        );
        assert_ne!(
            unsafe {
                AddAccessAllowedAceEx(
                    reversed,
                    ACL_REVISION,
                    0,
                    0x001f01ff,
                    system_sid.as_ptr().cast_mut().cast(),
                )
            },
            0
        );
        assert_eq!(
            sorted_acl_ace_bytes(first).unwrap(),
            sorted_acl_ace_bytes(reversed).unwrap()
        );

        // SDDL's generic read/execute ACE is mapped by Windows to the
        // specific FILE_GENERIC_READ | FILE_GENERIC_EXECUTE mask at readback.
        let mut generic_storage = empty_test_acl();
        let generic = generic_storage.as_mut_ptr().cast::<ACL>();
        assert_ne!(
            unsafe {
                AddAccessAllowedAceEx(
                    generic,
                    ACL_REVISION,
                    0,
                    0xa000_0000,
                    system_sid.as_ptr().cast_mut().cast(),
                )
            },
            0
        );
        let mut mapped_storage = empty_test_acl();
        let mapped = mapped_storage.as_mut_ptr().cast::<ACL>();
        assert_ne!(
            unsafe {
                AddAccessAllowedAceEx(
                    mapped,
                    ACL_REVISION,
                    0,
                    FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
                    system_sid.as_ptr().cast_mut().cast(),
                )
            },
            0
        );
        assert_eq!(
            sorted_acl_ace_bytes(generic).unwrap(),
            sorted_acl_ace_bytes(mapped).unwrap()
        );

        let mut deny_storage = empty_test_acl();
        let deny = deny_storage.as_mut_ptr().cast::<ACL>();
        assert_ne!(
            unsafe {
                AddAccessAllowedAceEx(
                    deny,
                    ACL_REVISION,
                    0,
                    0x001f01ff,
                    system_sid.as_ptr().cast_mut().cast(),
                )
            },
            0
        );
        let mut deny_ace = null_mut();
        assert_ne!(unsafe { GetAce(deny, 0, &mut deny_ace) }, 0);
        unsafe { (*deny_ace.cast::<ACE_HEADER>()).AceType = 1 }; // ACCESS_DENIED_ACE_TYPE
        assert_eq!(sorted_acl_ace_bytes(deny), Err(BrokerFault::Denied));

        let mut changed_storage = empty_test_acl();
        let changed = changed_storage.as_mut_ptr().cast::<ACL>();
        assert_ne!(
            unsafe {
                AddAccessAllowedAceEx(
                    changed,
                    ACL_REVISION,
                    0,
                    0x001f01ff,
                    system_sid.as_ptr().cast_mut().cast(),
                )
            },
            0
        );
        assert_ne!(
            unsafe {
                AddAccessAllowedAceEx(
                    changed,
                    ACL_REVISION,
                    0,
                    0x001200a0,
                    admin_sid.as_ptr().cast_mut().cast(),
                )
            },
            0
        );
        assert_ne!(
            sorted_acl_ace_bytes(first).unwrap(),
            sorted_acl_ace_bytes(changed).unwrap()
        );
    }

    #[test]
    fn launch_root_provisioning_rejects_relative_path_before_account_lookup() {
        assert_eq!(
            provision_trusted_launch_root("relative\\launch", "OzmaProvisionTest", "invalid"),
            Err(BrokerFault::Denied)
        );
    }

    #[test]
    fn launch_root_provisioning_rejects_non_directory_target() {
        static NEXT_PROVISION_FILE: AtomicU64 = AtomicU64::new(0);
        let file = std::env::temp_dir().join(format!(
            "ozmaos-launch-root-provision-file-{}-{}.tmp",
            std::process::id(),
            NEXT_PROVISION_FILE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&file, b"not a directory").expect("create non-directory fixture");
        let result = provision_trusted_launch_root(&file, "OzmaProvisionTest", "invalid");
        let _ = std::fs::remove_file(&file);
        assert_eq!(result, Err(BrokerFault::Denied));
    }

    #[test]
    fn keeper_sid_is_stable_distinct_and_service_specific() {
        let a = WorkloadKeeperSid::for_service_name("Ozma.Service-1").unwrap();
        let normalized = WorkloadKeeperSid::for_service_name("ozma.service-1").unwrap();
        let other = WorkloadKeeperSid::for_service_name("ozma.service-2").unwrap();
        assert_eq!(a, normalized);
        assert_ne!(a, other);
        assert_ne!(
            a.as_bytes(),
            WorkloadRestrictingSid::for_service_name("ozma.service-1")
                .unwrap()
                .as_bytes()
        );
        assert!(WorkloadKeeperSid::for_service_name("invalid/service").is_err());
    }

    #[test]
    fn keeper_primary_token_has_proven_loader_and_private_keeper_restricting_sids() {
        if std::env::var_os("OZMAOS_SKIP_WINE_TOKEN_RESTRICTION_TESTS").is_some() {
            return;
        }
        let sid = WorkloadKeeperSid::for_service_name("OzmaKeeperTokenTest").unwrap();
        let keeper = RestrictedJobKeeperToken::from_current_process(sid).unwrap();
        assert_ne!(unsafe { IsTokenRestricted(keeper.token.0) }, 0);
        assert_eq!(
            token_scalar_information(keeper.token.0, TokenType),
            Some(TokenPrimary as u32)
        );
        assert!(has_expected_keeper_sid(keeper.token.0, &sid).unwrap());
        let groups = token_information(keeper.token.0, TokenRestrictedSids).unwrap();
        let raw = unsafe { &*groups.words.as_ptr().cast::<TOKEN_GROUPS>() };
        assert_eq!(raw.GroupCount, 3);
        let users_sid = BuiltinUsersSid::new();
        assert!((0..raw.GroupCount as usize).any(|index| {
            let group = unsafe { raw.Groups.as_ptr().add(index).read_unaligned() };
            copied_sid(group.Sid).is_ok_and(|sid| sid.as_slice() == &users_sid.0)
        }));
        let restricted_sid = NtAuthorityRestrictedSid::new();
        assert!((0..raw.GroupCount as usize).any(|index| {
            let group = unsafe { raw.Groups.as_ptr().add(index).read_unaligned() };
            copied_sid(group.Sid).is_ok_and(|sid| sid.as_slice() == &restricted_sid.0)
        }));
    }

    #[test]
    fn keeper_starts_runnable_to_close_service_crash_handoff_cut() {
        let flags = job_keeper_process_creation_flags();
        assert_ne!(flags & EXTENDED_STARTUPINFO_PRESENT, 0);
        assert_eq!(flags & CREATE_SUSPENDED, 0);
    }

    #[test]
    fn inherited_recovery_impersonation_token_is_used_directly_for_access_check() {
        let token = open_current_impersonation_token().unwrap();
        let sid = current_user_sid_string().unwrap();
        let sddl = format!("D:P(A;;0x{JOB_OBJECT_RECOVERY_ACCESS:08x};;;{sid})");
        let wide = sddl.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        let mut descriptor = null_mut();
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    null_mut(),
                )
            },
            0
        );
        let descriptor = LocalSecurityDescriptor(descriptor);
        let absolute =
            absolute_security_descriptor(descriptor.0, "inherited recovery token regression")
                .unwrap();
        let _owner_group =
            supply_missing_descriptor_owner_group_from_token(absolute.descriptor(), token.0)
                .unwrap();
        let mapping = GENERIC_MAPPING {
            GenericRead: 0x0002_0004,
            GenericWrite: 0x0002_000b,
            GenericExecute: 0x0012_0000,
            GenericAll: JOB_OBJECT_ALL_ACCESS_MASK,
        };
        check_access_granted(
            absolute.descriptor(),
            token.0,
            &mapping,
            JOB_OBJECT_RECOVERY_ACCESS,
            "inherited recovery token regression",
        )
        .unwrap();
    }

    #[test]
    fn restricted_workload_token_removes_unapproved_privileges_and_has_service_restriction() {
        if std::env::var_os("OZMAOS_SKIP_WINE_TOKEN_RESTRICTION_TESTS").is_some() {
            eprintln!("skipping native restricted-token verification under Wine");
            return;
        }
        let service_name = "OzmaWorkloadTokenTest";
        let expected_sid = WorkloadRestrictingSid::for_service_name(service_name).unwrap();
        let token = RestrictedWorkloadLaunchToken::from_current_process(service_name)
            .expect("create restricted workload launch token");
        assert_ne!(unsafe { IsTokenRestricted(token.handle()) }, 0);
        assert_eq!(
            token_scalar_information(token.handle(), TokenType),
            Some(TokenPrimary as u32),
            "workload process creation requires a primary token"
        );
        assert!(has_expected_restricting_sid(token.handle(), &expected_sid).unwrap());
        let other_service_sid =
            WorkloadRestrictingSid::for_service_name("OzmaAnotherService").unwrap();
        assert!(!has_expected_restricting_sid(token.handle(), &other_service_sid).unwrap());
        let _access_check_token =
            validate_launch_token(token.handle(), Some(&expected_sid), &mut |_| {})
                .expect("restricted workload token passes the launch policy");
        let privileges = token_information(token.handle(), TokenPrivileges).unwrap();
        let raw = unsafe { &*privileges.words.as_ptr().cast::<TOKEN_PRIVILEGES>() };
        let count = raw.PrivilegeCount as usize;
        let records = unsafe { std::slice::from_raw_parts(raw.Privileges.as_ptr(), count) };
        assert!(records.iter().all(|privilege| {
            privilege.Attributes & windows_sys::Win32::Security::SE_PRIVILEGE_REMOVED != 0
                || [(23, 0)].contains(&(privilege.Luid.LowPart, privilege.Luid.HighPart))
        }));
        assert!(records.iter().any(|privilege| {
            (privilege.Luid.LowPart, privilege.Luid.HighPart) == (23, 0)
                && privilege.Attributes & windows_sys::Win32::Security::SE_PRIVILEGE_ENABLED != 0
        }));
    }

    #[test]
    fn restricted_workload_token_cannot_reopen_named_job() {
        if std::env::var_os("OZMAOS_SKIP_WINE_TOKEN_RESTRICTION_TESTS").is_some() {
            eprintln!("skipping native named Job Object token test under Wine");
            return;
        }
        let service_name = "OzmaNamedJobTokenTest";
        let token = RestrictedWorkloadLaunchToken::from_current_process(service_name)
            .expect("create restricted workload launch token");
        let root = TrustedLaunchRoot {
            path: PathBuf::new(),
            _components: Vec::new(),
            workload_token: Some(token),
            keeper_token: OnceLock::new(),
            test_only_untrusted: false,
        };
        let name = new_workload_job_name().unwrap();
        validate_workload_job_name(&name).unwrap();
        let security = workload_job_security_descriptor(&root).unwrap();
        let wide = name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        let mut attributes: SECURITY_ATTRIBUTES = unsafe { zeroed() };
        attributes.nLength = size_of::<SECURITY_ATTRIBUTES>() as u32;
        attributes.lpSecurityDescriptor = security.0;
        attributes.bInheritHandle = 0;
        unsafe { SetLastError(0) };
        let job = unsafe { CreateJobObjectW(&attributes, wide.as_ptr()) };
        assert!(!job.is_null(), "CreateJobObjectW: {:?}", last_error());
        assert_ne!(unsafe { GetLastError() }, ERROR_ALREADY_EXISTS);
        let _job = OwnedHandle(job);
        assert_eq!(
            verify_restricted_token_cannot_open_job(&name, &root).unwrap(),
            windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED
        );
    }

    #[cfg(debug_assertions)]
    #[test]
    fn candidate_acl_diagnostic_requires_successful_expected_access_result() {
        let outcome = |api_succeeded, allowed| AccessCheckOutcome {
            api_succeeded,
            allowed,
            granted: 0,
            error: 0,
        };
        assert!(access_expectation_met(&outcome(true, true), true));
        assert!(access_expectation_met(&outcome(true, false), false));
        assert!(!access_expectation_met(&outcome(true, true), false));
        assert!(!access_expectation_met(&outcome(false, false), false));
        assert!(candidate_scm_control_denial_met(
            false,
            Some(ERROR_ACCESS_DENIED as i32)
        ));
        assert!(!candidate_scm_control_denial_met(true, None));
        assert!(!candidate_scm_control_denial_met(false, Some(1060)));
        assert!(candidate_scm_boundary_control_denial_met(
            Some(ERROR_ACCESS_DENIED as i32),
            false,
            None,
        ));
        assert!(!candidate_scm_boundary_control_denial_met(
            Some(1060),
            false,
            None,
        ));
        assert!(candidate_scm_boundary_control_denial_met(
            None,
            false,
            Some(ERROR_ACCESS_DENIED as i32),
        ));
        assert!(!candidate_scm_boundary_control_denial_met(None, true, None));
    }

    #[cfg(debug_assertions)]
    #[test]
    fn candidate_scm_observations_are_buffered_until_after_revert() {
        let mut emitted = Vec::new();
        assert!(!emit_candidate_observations_after_revert(
            vec!["scm:stop".to_owned()],
            false,
            &mut |line| emitted.push(line.to_owned()),
        ));
        assert!(emitted.is_empty());
        assert!(emit_candidate_observations_after_revert(
            vec!["scm:stop".to_owned(), "scm:revert=true".to_owned()],
            true,
            &mut |line| emitted.push(line.to_owned()),
        ));
        assert_eq!(emitted, ["scm:stop", "scm:revert=true"]);
    }

    #[cfg(debug_assertions)]
    #[test]
    fn ownerless_pipe_sddl_converts_to_absolute_descriptor_for_access_check() {
        let sddl = "D:P(A;;GRGW;;;WD)"
            .encode_utf16()
            .chain(Some(0))
            .collect::<Vec<_>>();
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
        assert!(!descriptor.is_null());
        let descriptor = LocalSecurityDescriptor(descriptor);
        let absolute = absolute_security_descriptor(descriptor.0, "ownerless pipe test")
            .expect("DACL-only descriptor should convert without owner/group buffers");
        assert_ne!(
            unsafe { IsValidSecurityDescriptor(absolute.descriptor()) },
            0
        );
        let mut process_token = null_mut();
        assert_ne!(
            unsafe {
                OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_QUERY | TOKEN_DUPLICATE,
                    &mut process_token,
                )
            },
            0
        );
        let process_token = OwnedHandle(process_token);
        let _owner_group = supply_missing_descriptor_owner_group_from_token(
            absolute.descriptor(),
            process_token.0,
        )
        .expect("ownerless descriptors should use the creating token owner/group");
        let mut impersonation_token = null_mut();
        assert_ne!(
            unsafe {
                DuplicateToken(
                    process_token.0,
                    SecurityImpersonation,
                    &mut impersonation_token,
                )
            },
            0
        );
        let impersonation_token = OwnedHandle(impersonation_token);
        let mapping = GENERIC_MAPPING {
            GenericRead: FILE_GENERIC_READ,
            GenericWrite: FILE_GENERIC_WRITE,
            GenericExecute: FILE_GENERIC_EXECUTE,
            GenericAll: 0x001f_01ff,
        };
        let outcome = access_check_outcome(
            absolute.descriptor(),
            impersonation_token.0,
            &mapping,
            FILE_READ_DATA,
        );
        assert!(outcome.api_succeeded, "AccessCheck error {}", outcome.error);

        let mut null_dacl_storage = [0u64; 16];
        let null_dacl_descriptor = null_dacl_storage.as_mut_ptr().cast();
        assert_ne!(
            unsafe {
                windows_sys::Win32::Security::InitializeSecurityDescriptor(null_dacl_descriptor, 1)
            },
            0,
        );
        assert_ne!(
            unsafe { SetSecurityDescriptorDacl(null_dacl_descriptor, 1, null_mut(), 0) },
            0
        );
        assert!(absolute_security_descriptor(null_dacl_descriptor, "null DACL test").is_err());
    }

    #[cfg(debug_assertions)]
    #[test]
    fn restriction_probe_sids_are_valid() {
        for (name, sid) in RESTRICTION_PROBE_SIDS {
            assert_ne!(
                unsafe { IsValidSid(sid.0.as_ptr().cast_mut().cast()) },
                0,
                "invalid restriction probe SID {name}"
            );
        }
    }

    #[test]
    fn launch_token_privilege_policy_allows_only_ordinary_user_privileges() {
        const ENABLED: u32 = windows_sys::Win32::Security::SE_PRIVILEGE_ENABLED;
        for luid in [21, 23, 33, 34] {
            assert!(validate_launch_token_privileges(false, &[(luid, 0, ENABLED)]).is_ok());
            assert!(validate_launch_token_privileges(false, &[(luid, 0, 0)]).is_ok());
        }
        assert_eq!(
            validate_launch_token_privileges(false, &[(18, 0, 0)]),
            Err(BrokerFault::Denied),
            "disabled SeRestorePrivilege can still be enabled by the child"
        );
        assert!(validate_launch_token_privileges(
            false,
            &[(18, 0, windows_sys::Win32::Security::SE_PRIVILEGE_REMOVED)]
        )
        .is_ok());
        assert!(validate_launch_token_privileges(
            false,
            &[(
                0xffff,
                1,
                windows_sys::Win32::Security::SE_PRIVILEGE_REMOVED
            )]
        )
        .is_ok());
        for (low, high) in [
            (9, 0),  // SeTakeOwnershipPrivilege
            (18, 0), // SeRestorePrivilege
            (19, 0), // SeShutdownPrivilege can shut down the host
            (23, 1), // Unknown LUID sharing the low part of SeChangeNotifyPrivilege
            (24, 0), // Unlisted privilege
            (0xffff, 0),
        ] {
            assert_eq!(
                validate_launch_token_privileges(false, &[(low, high, ENABLED)]),
                Err(BrokerFault::Denied),
                "unlisted privilege LUID ({low}, {high}) was accepted"
            );
        }
        assert_eq!(
            validate_launch_token_privileges(true, &[]),
            Err(BrokerFault::Denied)
        );
    }

    #[test]
    fn primary_token_elevation_query_accepts_exact_required_buffer_length() {
        let mut process_token = null_mut();
        assert_ne!(
            unsafe {
                OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_QUERY | TOKEN_DUPLICATE,
                    &mut process_token,
                )
            },
            0
        );
        let process_token = OwnedHandle(process_token);
        let information = token_information(process_token.0, TokenElevation)
            .expect("query elevation from the primary process token");
        assert_eq!(information.byte_len, size_of::<TOKEN_ELEVATION>());

        let mut impersonation_token = null_mut();
        assert_ne!(
            unsafe {
                DuplicateToken(
                    process_token.0,
                    SecurityImpersonation,
                    &mut impersonation_token,
                )
            },
            0
        );
        assert!(!impersonation_token.is_null());
        drop(OwnedHandle(impersonation_token));
    }

    #[test]
    fn hosted_standard_user_token_has_no_privileged_launch_rights() {
        if std::env::var_os("OZMAOS_WINDOWS_REQUIRE_SECURITY_FIXTURES").is_none() {
            eprintln!("native standard-user token assertion skipped outside hosted Windows CI");
            return;
        }
        let mut process_token = null_mut();
        assert_ne!(
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut process_token) },
            0,
            "query hosted standard-user token"
        );
        let process_token = OwnedHandle(process_token);
        let information = token_information(process_token.0, TokenPrivileges)
            .expect("read hosted standard-user privileges");
        let privilege_offset = std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges);
        assert!(information.byte_len >= privilege_offset);
        let token_privileges = unsafe { &*information.words.as_ptr().cast::<TOKEN_PRIVILEGES>() };
        let count = token_privileges.PrivilegeCount as usize;
        let required = count
            .checked_mul(size_of::<LUID_AND_ATTRIBUTES>())
            .and_then(|bytes| privilege_offset.checked_add(bytes))
            .expect("host token privilege list size");
        assert!(required <= information.byte_len);
        let records =
            unsafe { std::slice::from_raw_parts(token_privileges.Privileges.as_ptr(), count) }
                .iter()
                .map(|privilege| {
                    (
                        privilege.Luid.LowPart,
                        privilege.Luid.HighPart,
                        privilege.Attributes,
                    )
                })
                .collect::<Vec<_>>();
        eprintln!("native standard-user token privileges (LUID, attributes): {records:?}");
        assert_eq!(
            validate_launch_token_privileges(false, &records),
            Ok(()),
            "the native helper account has privileges outside the documented allowlist"
        );
        drop(reject_privileged_inherited_token().expect("validate non-admin launch token"));
    }

    fn writable_launch_fixture() -> (Arc<TrustedLaunchRoot>, NativeProcessLaunch) {
        let source = std::env::current_exe().expect("current test executable");
        let base = std::env::temp_dir().join(format!(
            "ozmaos-writable-launch-{}-{}-{}",
            std::process::id(),
            NEXT_DATABASE.fetch_add(1, Ordering::SeqCst),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock after epoch")
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let binary = base.join("bin");
        std::fs::create_dir_all(&binary).expect("create writable launch fixture");
        let image = binary.join(source.file_name().expect("test executable name"));
        std::fs::copy(source, &image).expect("copy launch fixture image");
        let handle = open_directory_component(&base).expect("open writable fixture root");
        let path = final_path_for_handle(handle.0).expect("resolve writable fixture root");
        drop(handle);
        let root = Arc::new(TrustedLaunchRoot {
            path,
            _components: Vec::new(),
            workload_token: None,
            keeper_token: OnceLock::new(),
            test_only_untrusted: true,
        });
        let launch = NativeProcessLaunch {
            image,
            arguments: Vec::new(),
            working_directory: None,
            resource_limits: WindowsJobResourceLimits::default(),
        };
        (root, launch)
    }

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
            session_log_limits: None,
            settings: None,
        }
    }

    // Simulate the external keeper's object reference while a manager is
    // dropped. It deliberately retains only synchronization access; startup
    // must reopen the named job with its own service rights.
    fn retain_named_job_for_restart(
        manager: &WindowsWorkloadProcessManager,
        workload_id: &str,
    ) -> OwnedHandle {
        let name = manager
            .state
            .lock()
            .unwrap()
            .records
            .get(workload_id)
            .and_then(|record| record.process_group.as_ref())
            .expect("submitted workload has a process group")
            .job_name
            .clone();
        let wide = name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        let handle = unsafe { OpenJobObjectW(JOB_OBJECT_SYNCHRONIZE_ACCESS, 0, wide.as_ptr()) };
        assert!(!handle.is_null(), "OpenJobObjectW: {:?}", last_error());
        OwnedHandle(handle)
    }

    fn long_running_launch() -> NativeProcessLaunch {
        fixture_launch("launch_tree_child_fixture")
    }

    fn fixture_launch(test_name: &str) -> NativeProcessLaunch {
        let source = std::env::current_exe().unwrap();
        let root = trusted_fixture_root();
        let image = root
            .path()
            .join(source.file_name().expect("test executable name"));
        NativeProcessLaunch {
            image,
            arguments: vec![
                OsString::from("--exact"),
                OsString::from(format!("workload_process::tests::{test_name}")),
                OsString::from("--ignored"),
            ],
            working_directory: None,
            resource_limits: WindowsJobResourceLimits::default(),
        }
    }

    #[test]
    fn windows_job_resource_limits_validate_bounds() {
        let default = WindowsJobResourceLimits::default();
        assert!(default.validate().is_ok());

        for cpu_rate_basis_points in [0, 10_001] {
            assert!(WindowsJobResourceLimits {
                cpu_rate_basis_points,
                ..default
            }
            .validate()
            .is_err());
        }
        for job_memory_limit_bytes in [
            WindowsJobResourceLimits::MIN_MEMORY_BYTES - 1,
            WindowsJobResourceLimits::MAX_MEMORY_BYTES + 1,
        ] {
            assert!(WindowsJobResourceLimits {
                job_memory_limit_bytes,
                ..default
            }
            .validate()
            .is_err());
        }
        for active_process_limit in [0, WindowsJobResourceLimits::MAX_ACTIVE_PROCESSES + 1] {
            assert!(WindowsJobResourceLimits {
                active_process_limit,
                ..default
            }
            .validate()
            .is_err());
        }
        assert!(WindowsJobResourceLimits {
            cpu_rate_basis_points: 1,
            job_memory_limit_bytes: WindowsJobResourceLimits::MIN_MEMORY_BYTES,
            active_process_limit: 1,
        }
        .validate()
        .is_ok());
        assert!(WindowsJobResourceLimits {
            cpu_rate_basis_points: 10_000,
            job_memory_limit_bytes: WindowsJobResourceLimits::MAX_MEMORY_BYTES,
            active_process_limit: WindowsJobResourceLimits::MAX_ACTIVE_PROCESSES,
        }
        .validate()
        .is_ok());
    }

    #[test]
    fn native_job_limits_are_configured_and_read_back_exactly() {
        if std::env::var_os("OZMAOS_SKIP_WINE_JOB_LIMIT_TESTS").is_some() {
            eprintln!("skipping Job Object resource-limit readback under Wine");
            return;
        }
        let job = unsafe { CreateJobObjectW(null(), null()) };
        assert!(
            !job.is_null(),
            "CreateJobObjectW failed: {:?}",
            last_error()
        );
        let job = OwnedHandle(job);
        let expected = WindowsJobResourceLimits::default();
        apply_and_verify_job_resource_limits(job.0, expected).unwrap();
        assert_eq!(query_job_resource_limits(job.0).unwrap(), expected);
        let mut effective: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        assert_ne!(
            unsafe {
                QueryInformationJobObject(
                    job.0,
                    JobObjectExtendedLimitInformation,
                    (&mut effective as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                    null_mut(),
                )
            },
            0,
            "QueryInformationJobObject extended limits: {:?}",
            last_error()
        );
        assert_ne!(
            effective.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            0,
            "closing the last keeper handle must terminate any remaining job members"
        );
    }

    fn digest_path(path: &std::path::Path) -> String {
        let digest = Sha256::digest(std::fs::read(path).unwrap());
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn invalid_host_resource_policy_denies_before_image_open_or_process_creation() {
        let mut launch = long_running_launch();
        launch.image = PathBuf::from("missing-image-for-invalid-resource-policy.exe");
        launch.resource_limits.active_process_limit = 0;
        let digest = "a".repeat(64);
        let registry = test_registry([(digest.clone(), launch)]);
        let mut manager = WindowsWorkloadProcessManager::new(registry);
        let session = test_session("owner-invalid-limits", "app-invalid-limits", "session");
        let request = WorkloadSubmitRequest {
            workload_id: "invalid-limits".to_owned(),
            expected_store_revision: 0,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: digest,
        };

        assert_eq!(
            manager.submit(&session, "invalid-limits-request", &request),
            Err(BrokerFault::Unavailable)
        );
        assert_eq!(
            manager
                .test_hooks
                .launch_count
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        let state = manager.state.lock().unwrap();
        assert_eq!(state.store_revision, 0);
        assert!(!state.records.contains_key("invalid-limits"));
    }

    #[test]
    fn launch_registry_without_configured_root_denies_before_image_verification() {
        let launch = long_running_launch();
        let digest = digest_path(&launch.image);
        let mut manager = WindowsWorkloadProcessManager::new(NativeProcessLaunchRegistry::new([(
            digest.clone(),
            launch,
        )]));
        let session = test_session("owner-no-root", "app-no-root", "session-no-root");
        let request = WorkloadSubmitRequest {
            workload_id: "no-root".to_owned(),
            expected_store_revision: 0,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: digest,
        };

        assert_eq!(
            manager.submit(&session, "no-root-request", &request),
            Err(BrokerFault::Unavailable)
        );
        assert_eq!(manager.image_verification_attempts_for_test(), 0);
        assert_eq!(manager.launch_count_for_test(), 0);
    }

    #[test]
    fn configured_launch_root_rejects_untrusted_user_owned_directory() {
        let path = std::env::temp_dir().join(format!(
            "ozmaos-untrusted-launch-root-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        assert!(matches!(
            TrustedLaunchRoot::open(&path),
            Err(BrokerFault::Denied)
        ));
    }

    #[test]
    fn configured_launch_root_rejects_mutation_acl_grants() {
        let Some(path) = std::env::var_os("OZMAOS_WINDOWS_TEST_UNSAFE_LAUNCH_ROOT") else {
            eprintln!("unsafe launch-root ACL fixture unavailable; native ACL case skipped");
            return;
        };
        assert!(matches!(
            TrustedLaunchRoot::open(path),
            Err(BrokerFault::Denied)
        ));
    }

    #[test]
    fn configured_launch_root_rejects_hosted_reparse_fixture() {
        let Some(path) = std::env::var_os("OZMAOS_WINDOWS_TEST_REPARSE_LAUNCH_ROOT") else {
            if std::env::var_os("OZMAOS_WINDOWS_REQUIRE_SECURITY_FIXTURES").is_some() {
                panic!("native Windows test requires the junction launch-root fixture");
            }
            eprintln!("junction launch-root fixture unavailable; local/Wine case skipped");
            return;
        };
        let path = PathBuf::from(path);
        let handle = open_directory_component(&path).expect("open junction without following it");
        let mut information: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
        assert_ne!(
            unsafe { GetFileInformationByHandle(handle.0, &mut information) },
            0
        );
        assert_ne!(
            information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT,
            0,
            "host fixture is not a reparse point"
        );
        assert!(matches!(
            TrustedLaunchRoot::open(path),
            Err(BrokerFault::Denied)
        ));
    }

    #[test]
    fn launch_root_acl_rejects_broad_write_grants() {
        let sddl: Vec<u16> = "D:P(A;;FA;;;WD)".encode_utf16().chain(Some(0)).collect();
        let mut descriptor = null_mut();
        assert_ne!(
            unsafe {
                crate::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    crate::SDDL_REVISION_1,
                    &mut descriptor,
                    null_mut(),
                )
            },
            0
        );
        let _descriptor = crate::SecurityDescriptorAllocation(descriptor.cast());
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
        assert_eq!(
            validate_no_untrusted_mutation_aces(dacl, true, true, "broad-write test fixture"),
            Err(BrokerFault::Denied)
        );
    }

    #[test]
    fn launch_root_acl_rejects_object_callback_and_other_ace_forms() {
        for ace_type in 2u8..=17 {
            let sddl: Vec<u16> = "D:P(A;;FA;;;WD)".encode_utf16().chain(Some(0)).collect();
            let mut descriptor = null_mut();
            assert_ne!(
                unsafe {
                    crate::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        sddl.as_ptr(),
                        crate::SDDL_REVISION_1,
                        &mut descriptor,
                        null_mut(),
                    )
                },
                0
            );
            let _descriptor = crate::SecurityDescriptorAllocation(descriptor.cast());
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
            let mut raw = null_mut();
            assert_ne!(unsafe { GetAce(dacl, 0, &mut raw) }, 0);
            assert!(!raw.is_null());
            unsafe { (*raw.cast::<ACE_HEADER>()).AceType = ace_type };
            assert_eq!(
                validate_no_untrusted_mutation_aces(
                    dacl,
                    true,
                    true,
                    "unsupported-ACE test fixture"
                ),
                Err(BrokerFault::Denied),
                "ACE form {ace_type} was accepted without decoding"
            );
        }
    }

    #[test]
    fn windows_ordinal_path_comparison_handles_unicode_and_component_boundaries() {
        let root = Path::new(r"\\?\C:\OzmaOS\Café");
        let ordinary_image = Path::new(r"c:\ozmaos\CAFÉ\bin\app.exe");
        assert!(same_windows_path(
            Path::new(r"\\?\C:\OzmaOS\Café\bin\app.exe"),
            Path::new(r"c:\ozmaos\CAFÉ\bin\app.exe")
        ));
        assert!(path_is_within_root(root, ordinary_image));
        assert_eq!(
            windows_path_relative(root, ordinary_image),
            Some("bin\\app.exe".encode_utf16().collect())
        );
        assert!(!path_is_within_root(
            root,
            Path::new(r"C:\OzmaOS\Café-escape\app.exe")
        ));
        assert!(!path_is_within_root(
            root,
            Path::new(r"C:\OzmaOS\Cafe\app.exe")
        ));
    }

    #[test]
    fn launch_root_component_open_rejects_directory_reparse_points() {
        let base = std::env::temp_dir().join(format!("ozmaos-reparse-test-{}", std::process::id()));
        let target = base.join("target");
        let link = base.join("link");
        std::fs::create_dir_all(&target).unwrap();
        let target_wide = target
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<_>>();
        let link_wide = link
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<_>>();
        let created = unsafe {
            CreateSymbolicLinkW(
                link_wide.as_ptr(),
                target_wide.as_ptr(),
                SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE,
            )
        };
        if created == 0 {
            eprintln!("directory symlink creation unavailable; reparse test skipped");
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        let handle = match open_directory_component(&link) {
            Ok(handle) => handle,
            Err(_) => {
                eprintln!("directory reparse handles unavailable; reparse test skipped");
                let _ = std::fs::remove_dir_all(&base);
                return;
            }
        };
        assert_eq!(
            validate_directory_handle(
                handle.0,
                true,
                false,
                true,
                "directory-reparse test fixture",
                reject_privileged_inherited_token()
                    .expect("current process token is accepted")
                    .0,
            ),
            Err(BrokerFault::Denied)
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn verified_image_and_parent_handles_block_replacement_until_dropped() {
        let (root, launch) = writable_launch_fixture();
        let digest = digest_path(&launch.image);
        let renamed = launch.image.with_extension("replacement.exe");
        let parent = launch.image.parent().unwrap().to_path_buf();
        let renamed_parent = parent.with_file_name("bin-replacement");
        let verified = verify_image_digest(&root, &launch, &digest, None, &mut |_| {}).unwrap();

        assert!(
            std::fs::rename(&launch.image, &renamed).is_err(),
            "verified launch image was replaceable while its handles were held"
        );
        match std::fs::rename(&parent, &renamed_parent) {
            Err(_) => {}
            Ok(()) if std::env::var_os("OZMAOS_WINDOWS_REQUIRE_SECURITY_FIXTURES").is_some() => {
                panic!("verified image parent was replaceable while its handles were held");
            }
            Ok(()) => {
                eprintln!("Wine allowed directory rename despite the held handle; native case required in CI");
                std::fs::rename(&renamed_parent, &parent)
                    .expect("restore directory after unsupported Wine rename behavior");
            }
        }
        drop(verified);
        std::fs::rename(&launch.image, &renamed)
            .expect("image replacement should be possible after launch guards close");
        std::fs::rename(&parent, &renamed_parent)
            .expect("parent replacement should be possible after launch guards close");
        let fixture_root = renamed_parent.parent().expect("fixture root");
        let _ = std::fs::remove_dir_all(fixture_root);
    }

    #[test]
    fn launch_image_outside_configured_root_is_denied_before_launch() {
        let mut launch = long_running_launch();
        launch.image = PathBuf::from(
            std::env::var_os("SystemRoot")
                .expect("Windows SystemRoot")
                .to_string_lossy()
                .to_string(),
        )
        .join("System32")
        .join("ping.exe");
        let digest = digest_path(&launch.image);
        let mut manager =
            WindowsWorkloadProcessManager::new(test_registry([(digest.clone(), launch)]));
        let session = test_session("owner-outside-root", "app-outside-root", "session");
        let request = WorkloadSubmitRequest {
            workload_id: "outside-root".to_owned(),
            expected_store_revision: 0,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: digest,
        };

        assert_eq!(
            manager.submit(&session, "outside-root-request", &request),
            Err(BrokerFault::Denied)
        );
        assert_eq!(manager.launch_count_for_test(), 0);
    }

    #[test]
    fn launch_is_bound_replay_safe_and_stopped_before_commit() {
        let launch = long_running_launch();
        let digest = digest_path(&launch.image);
        let registry = test_registry([(digest.clone(), launch)]);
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

        // Workload IDs are durable identities, including after Stop. A new
        // request cannot re-admit an existing stopped record; callers must
        // choose a fresh ID, so the active-workload cap only needs to count
        // new records and pending Starts.
        let resubmit = WorkloadSubmitRequest {
            expected_store_revision: 2,
            ..submit.clone()
        };
        assert_eq!(
            manager.submit(&session, "submit-after-stop", &resubmit),
            Err(BrokerFault::Conflict)
        );
        assert_eq!(manager.launch_count_for_test(), 1);
        let state = manager.state.lock().unwrap();
        assert_eq!(state.store_revision, 2);
        assert_eq!(state.records.len(), 1);
        assert_eq!(
            state.records["workload-a"].desired.phase,
            WorkloadDesiredPhase::Stopped
        );
        assert!(!state.replay.contains_key(&ReplayKey {
            binding: Binding::try_from(&session).unwrap(),
            request_id: "submit-after-stop".to_owned(),
        }));
    }

    #[test]
    fn shutdown_closes_provider_gate_when_no_jobs_exist() {
        let mut manager =
            WindowsWorkloadProcessManager::new(NativeProcessLaunchRegistry::default());
        let session = test_session("owner-shutdown", "app-shutdown", "session-shutdown");
        manager
            .shutdown(std::time::Instant::now() + std::time::Duration::from_secs(10))
            .expect("empty manager shuts down");
        assert_eq!(
            manager.get(&session, "missing-after-shutdown"),
            Err(BrokerFault::Unavailable)
        );
    }

    #[test]
    fn shutdown_persists_job_release_and_signals_keeper_after_drain() {
        let database = TestDatabase::new();
        let launch = long_running_launch();
        let digest = digest_path(&launch.image);
        let mut manager = WindowsWorkloadProcessManager::open_sqlite(
            &database.path,
            test_registry([(digest.clone(), launch)]),
        )
        .unwrap();
        let session = test_session("owner-shutdown-keeper", "app-shutdown-keeper", "session");
        let request = WorkloadSubmitRequest {
            workload_id: "shutdown-keeper-workload".to_owned(),
            expected_store_revision: 0,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: digest,
        };
        manager
            .submit(&session, "shutdown-keeper-submit", &request)
            .unwrap();
        let job_name = manager
            .state
            .lock()
            .unwrap()
            .records
            .get("shutdown-keeper-workload")
            .unwrap()
            .process_group
            .as_ref()
            .unwrap()
            .job_name
            .clone();
        let event_name = keeper_release_event_name(&job_name);
        let wide_event_name = event_name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        let event = unsafe { CreateEventW(null(), 1, 0, wide_event_name.as_ptr()) };
        assert!(!event.is_null(), "CreateEventW: {:?}", last_error());
        let event = OwnedHandle(event);
        assert_ne!(unsafe { GetLastError() }, ERROR_ALREADY_EXISTS);

        manager
            .shutdown(std::time::Instant::now() + std::time::Duration::from_secs(30))
            .expect("shutdown drains and releases workload job");

        assert_eq!(
            unsafe { WaitForSingleObject(event.0, 0) },
            WAIT_OBJECT_0,
            "shutdown must signal the keeper only after the job has drained"
        );
        let connection = manager.journal.as_ref().unwrap().lock().unwrap();
        let (observation, persisted_job_name): (String, Option<String>) = connection
            .query_row(
                "SELECT observation,job_name FROM workload_records WHERE workload_id=?1",
                ["shutdown-keeper-workload"],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(observation, "lost");
        assert_eq!(persisted_job_name, None);
        let pending_releases: i64 = connection
            .query_row("SELECT count(*) FROM workload_keeper_releases", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(pending_releases, 0);
    }

    #[test]
    fn current_manager_ace_registry_retains_only_explicit_new_tuples() {
        let mut ownership = CurrentManagerAceOwnership::default();
        assert_eq!(ownership.counts(), (0, 0));

        let key = CurrentAceObjectKey {
            object_kind: CurrentAceObjectKind::Desktop,
            parent_station_name: "Service-0x0-current$".to_owned(),
            object_name: "Default".to_owned(),
        };
        let handle = Arc::new(UserObjectHandle(null_mut(), true));
        let weak_handle = Arc::downgrade(&handle);
        let parent_handle = Arc::new(UserObjectHandle(null_mut(), false));
        let weak_parent_handle = Arc::downgrade(&parent_handle);
        let tuple = CurrentAceTuple {
            access_mask: DESKTOP_ALL_ACCESS,
            trustee_sid: vec![1, 2, 3, 4],
        };
        ownership.record_newly_journaled_ace(
            key.clone(),
            handle.clone(),
            Some(parent_handle.clone()),
            tuple.clone(),
        );
        assert_eq!(
            Arc::strong_count(&handle),
            2,
            "tracked ownership retains the handle"
        );
        ownership.record_newly_journaled_ace(
            key.clone(),
            handle.clone(),
            Some(parent_handle.clone()),
            tuple,
        );

        assert_eq!(ownership.counts(), (1, 1));
        assert_eq!(
            ownership
                .entries()
                .into_iter()
                .map(|(key, _handle, _parent, tuples)| (key, tuples.len()))
                .collect::<Vec<_>>(),
            vec![(key, 1)],
            "pre-existing or legacy rows are not claimed unless the caller records a successful new journal write"
        );
        assert_eq!(weak_handle.strong_count(), 2);
        assert_eq!(weak_parent_handle.strong_count(), 2);
    }

    #[test]
    fn sqlite_reopen_with_retained_job_preserves_replay_without_relaunch() {
        let database = TestDatabase::new();
        let launch = long_running_launch();
        let digest = digest_path(&launch.image);
        let registry = test_registry([(digest.clone(), launch)]);
        let session = test_session("owner-db", "app-db", "session-db");
        let submit = WorkloadSubmitRequest {
            workload_id: "durable-workload".to_owned(),
            expected_store_revision: 0,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: digest,
        };
        let (first, retained_job) = {
            let mut manager =
                WindowsWorkloadProcessManager::open_sqlite(&database.path, registry.clone())
                    .unwrap();
            let response = manager.submit(&session, "durable-submit", &submit).unwrap();
            let retained_job = retain_named_job_for_restart(&manager, "durable-workload");
            (response, retained_job)
        };
        assert_eq!(first.store_revision, 1);

        let mut reopened =
            WindowsWorkloadProcessManager::open_sqlite(&database.path, registry.clone()).unwrap();
        drop(retained_job);
        let recovered = reopened.get(&session, "durable-workload").unwrap();
        assert_eq!(recovered.desired.phase, WorkloadDesiredPhase::Running);
        assert_eq!(recovered.observed.phase, WorkloadObservedPhase::Lost);
        assert_eq!(
            recovered.observed.failure,
            Some(WorkloadFailureCode::ProcessExited)
        );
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
            .process_group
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
    fn committed_submit_with_retained_job_recovers_lost_and_replays_without_launch() {
        let database = TestDatabase::new();
        let launch = long_running_launch();
        let digest = digest_path(&launch.image);
        let registry = test_registry([(digest.clone(), launch)]);
        let session = test_session("owner-cut-resume", "app-cut-resume", "session-cut-resume");
        let request = WorkloadSubmitRequest {
            workload_id: "commit-before-resume".to_owned(),
            expected_store_revision: 0,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: digest,
        };
        let mut manager =
            WindowsWorkloadProcessManager::open_sqlite(&database.path, registry.clone()).unwrap();
        manager.submit(&session, "cut-submit", &request).unwrap();
        let retained_job = retain_named_job_for_restart(&manager, "commit-before-resume");
        drop(manager);
        let mut reopened =
            WindowsWorkloadProcessManager::open_sqlite(&database.path, registry).unwrap();
        drop(retained_job);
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
            .process_group
            .is_none());
    }

    #[test]
    fn uncertain_submit_reconciles_durable_receipt_without_relaunch() {
        let database = TestDatabase::new();
        let launch = long_running_launch();
        let digest = digest_path(&launch.image);
        let mut manager = WindowsWorkloadProcessManager::open_sqlite(
            &database.path,
            test_registry([(digest.clone(), launch)]),
        )
        .unwrap();
        let session = test_session(
            "owner-uncertain-submit",
            "app-uncertain-submit",
            "session-uncertain-submit",
        );
        let request = WorkloadSubmitRequest {
            workload_id: "uncertain-submit".to_owned(),
            expected_store_revision: 0,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: digest,
        };
        manager
            .test_hooks
            .fail_after_submit_commit
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            manager.submit(&session, "uncertain-submit-id", &request),
            Err(BrokerFault::Uncertain)
        );
        let retry = manager
            .submit(&session, "uncertain-submit-id", &request)
            .unwrap();
        assert!(retry.replayed);
        assert_eq!(
            manager
                .test_hooks
                .launch_count
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(
            manager
                .get(&session, "uncertain-submit")
                .unwrap()
                .observed
                .phase,
            WorkloadObservedPhase::Lost
        );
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
    fn sqlite_workload_manager_pins_database_path_until_drop() {
        let database = TestDatabase::new();
        let moved = database.directory.with_extension("moved");
        let manager = WindowsWorkloadProcessManager::open_sqlite(
            &database.path,
            NativeProcessLaunchRegistry::default(),
        )
        .unwrap();
        assert!(database.path.is_file());
        assert!(std::fs::rename(&database.directory, &moved).is_err());
        drop(manager);
        std::fs::rename(&database.directory, &moved).unwrap();
        std::fs::rename(&moved, &database.directory).unwrap();
    }

    #[test]
    fn failed_journal_write_terminates_suspended_child_without_record() {
        let database = TestDatabase::new();
        let launch = long_running_launch();
        let digest = digest_path(&launch.image);
        let mut manager = WindowsWorkloadProcessManager::open_sqlite(
            &database.path,
            test_registry([(digest.clone(), launch)]),
        )
        .unwrap();
        let journal = manager.journal.as_ref().unwrap().clone();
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
            test_registry([(digest.clone(), launch)]),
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
        let journal = manager.journal.as_ref().unwrap().clone();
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
            WorkloadObservedPhase::Stopping,
            "keep uncertain stop intent visible until the retry commits"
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
            test_registry([(digest.clone(), launch)]),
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
    fn fresh_workload_database_has_v4_named_job_and_window_object_schema() {
        let database = TestDatabase::new();
        let manager = WindowsWorkloadProcessManager::open_sqlite(
            &database.path,
            NativeProcessLaunchRegistry::default(),
        )
        .unwrap();
        drop(manager);

        let connection = Connection::open(&database.path).unwrap();
        let version: i64 = connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, WORKLOAD_SQLITE_SCHEMA_VERSION);
        let schema: String = connection
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='window_object_ace_ownership'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            normalize_sql(&schema),
            normalize_sql(WINDOW_OBJECT_ACE_OWNERSHIP_SCHEMA)
        );
        connection
            .execute(
                "INSERT INTO window_object_ace_ownership(object_kind,object_name,parent_station_name,identity_state,ace_type,ace_flags,access_mask,trustee_sid,owner_sid,group_sid,baseline_dacl_sha256,ownership_state) VALUES(?1,?2,?2,'resolved',?3,?4,?5,?6,?7,?8,?9,?10)",
                params![
                    "window_station",
                    "Service-0x0-1$",
                    0,
                    0,
                    WINDOW_STATION_ALL_ACCESS as i64,
                    vec![1u8, 1, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0],
                    vec![1u8, 1, 0, 0, 0, 0, 0, 5, 2, 0, 0, 0],
                    vec![1u8, 1, 0, 0, 0, 0, 0, 5, 3, 0, 0, 0],
                    vec![9u8; 32],
                    "pending"
                ],
            )
            .unwrap();
        assert!(connection
            .execute(
                "INSERT INTO window_object_ace_ownership(object_kind,object_name,parent_station_name,identity_state,ace_type,ace_flags,access_mask,trustee_sid,owner_sid,group_sid,baseline_dacl_sha256,ownership_state) VALUES('unknown','Service-0x0-1$','Service-0x0-1$','resolved',0,0,1,X'0100000000000000',X'0100000000000000',X'0100000000000000',zeroblob(32),'pending')",
                [],
            )
            .is_err());
    }

    #[test]
    fn v2_migration_preserves_ace_rows_and_marks_desktop_identity_unresolved() {
        let mut connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(&format!(
                "{}; {}; {}; {}; \
                 INSERT INTO workload_meta(singleton,store_revision) VALUES(1,7); \
                 PRAGMA user_version={};",
                WORKLOAD_META_SCHEMA,
                WORKLOAD_RECORDS_SCHEMA_V3,
                WORKLOAD_RECEIPTS_SCHEMA,
                WINDOW_OBJECT_ACE_OWNERSHIP_V2_SCHEMA,
                WORKLOAD_SQLITE_SCHEMA_VERSION_V2,
            ))
            .unwrap();
        connection
            .execute(
                "INSERT INTO workload_records(workload_id,owner,app_instance,session_id,workload_revision,backend,artifact_digest,desired_phase,observation,failure,admission_reservation_id) VALUES('v2-workload','owner','app','session',1,'native_process',?1,'stopped','stopped',NULL,NULL)",
                ["a".repeat(64)],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO workload_receipts(owner,app_instance,session_id,request_id,operation,request_hash,store_revision,workload_revision) VALUES('owner','app','session','request','submit',?1,7,1)",
                [vec![7u8; 32]],
            )
            .unwrap();
        let row = |kind: &str, name: &str, trustee: u8| {
            connection
                .execute(
                    "INSERT INTO window_object_ace_ownership(object_kind,object_name,ace_type,ace_flags,access_mask,trustee_sid,owner_sid,group_sid,baseline_dacl_sha256,ownership_state) VALUES(?1,?2,0,0,?3,?4,?5,?6,?7,'pending')",
                    params![
                        kind,
                        name,
                        if kind == "desktop" { DESKTOP_ALL_ACCESS } else { WINDOW_STATION_ALL_ACCESS } as i64,
                        vec![1u8, 1, 0, 0, 0, 0, 0, 5, trustee, 0, 0, 0],
                        vec![1u8, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0],
                        vec![1u8, 1, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0],
                        vec![trustee; 32],
                    ],
                )
                .unwrap();
        };
        row("window_station", "Service-0x0-old$", 40);
        row("desktop", "Default", 41);

        migrate_workload_database(&mut connection).unwrap();

        let version: i64 = connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, WORKLOAD_SQLITE_SCHEMA_VERSION);
        assert_eq!(
            connection
                .query_row("SELECT count(*) FROM workload_records", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            1
        );
        assert_eq!(
            connection
                .query_row("SELECT count(*) FROM workload_receipts", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            1
        );
        let ace_rows = connection
            .prepare("SELECT object_kind,object_name,parent_station_name,identity_state,ace_type,ace_flags,access_mask,trustee_sid,owner_sid,group_sid,baseline_dacl_sha256,ownership_state FROM window_object_ace_ownership ORDER BY object_kind")
            .unwrap()
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, Vec<u8>>(7)?,
                    row.get::<_, Vec<u8>>(8)?,
                    row.get::<_, Vec<u8>>(9)?,
                    row.get::<_, Vec<u8>>(10)?,
                    row.get::<_, String>(11)?,
                ))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(ace_rows.len(), 2);
        let desktop = ace_rows.iter().find(|row| row.0 == "desktop").unwrap();
        assert_eq!(desktop.1, "Default");
        assert_eq!(desktop.2, "");
        assert_eq!(desktop.3, "legacy_unresolved");
        assert_eq!(
            (desktop.4, desktop.5, desktop.6),
            (0, 0, DESKTOP_ALL_ACCESS as i64)
        );
        assert_eq!(desktop.7, vec![1, 1, 0, 0, 0, 0, 0, 5, 41, 0, 0, 0]);
        assert_eq!(desktop.8, vec![1, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0]);
        assert_eq!(desktop.9, vec![1, 1, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0]);
        assert_eq!(desktop.10, vec![41; 32]);
        assert_eq!(desktop.11, "pending");
        let station = ace_rows
            .iter()
            .find(|row| row.0 == "window_station")
            .unwrap();
        assert_eq!(station.2, "Service-0x0-old$");
        assert_eq!(station.3, "resolved");
        assert_eq!(
            (station.4, station.5, station.6),
            (0, 0, WINDOW_STATION_ALL_ACCESS as i64)
        );
        assert_eq!(station.7, vec![1, 1, 0, 0, 0, 0, 0, 5, 40, 0, 0, 0]);
        assert_eq!(station.8, vec![1, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0]);
        assert_eq!(station.9, vec![1, 1, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0]);
        assert_eq!(station.10, vec![40; 32]);
        assert_eq!(station.11, "pending");
    }

    #[test]
    fn same_named_desktops_are_scoped_to_distinct_parent_stations() {
        let journal = test_ace_journal();
        let owner_sid = vec![1u8, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0];
        let group_sid = vec![1u8, 1, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0];
        let trustee_sid = vec![1u8, 1, 0, 0, 0, 0, 0, 5, 44, 0, 0, 0];
        for (station, marker) in [("Service-0x0-a$", 0x11), ("Service-0x0-b$", 0x22)] {
            let metadata = WindowObjectMetadata {
                owner_sid: owner_sid.clone(),
                group_sid: group_sid.clone(),
                dacl_hash: [marker; 32],
            };
            persist_pending_ace(
                &journal,
                "desktop",
                station,
                "Default",
                &trustee_sid,
                DESKTOP_ALL_ACCESS,
                &metadata,
            )
            .unwrap();
        }
        let first = journaled_ace_state(
            &journal,
            "desktop",
            "Service-0x0-a$",
            "Default",
            &trustee_sid,
            DESKTOP_ALL_ACCESS,
        )
        .unwrap()
        .unwrap();
        let second = journaled_ace_state(
            &journal,
            "desktop",
            "Service-0x0-b$",
            "Default",
            &trustee_sid,
            DESKTOP_ALL_ACCESS,
        )
        .unwrap()
        .unwrap();
        assert_eq!(first.3, vec![0x11; 32]);
        assert_eq!(second.3, vec![0x22; 32]);
        assert_eq!(
            journal
                .lock()
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM window_object_ace_ownership",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            2
        );
    }

    #[test]
    fn legacy_unresolved_desktop_guard_matches_only_the_exact_ace_tuple() {
        let journal = test_ace_journal();
        let trustee_sid = vec![1u8, 1, 0, 0, 0, 0, 0, 5, 44, 0, 0, 0];
        journal
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO window_object_ace_ownership(object_kind,object_name,parent_station_name,identity_state,ace_type,ace_flags,access_mask,trustee_sid,owner_sid,group_sid,baseline_dacl_sha256,ownership_state) VALUES('desktop','Default','','legacy_unresolved',0,0,?1,?2,?3,?4,?5,'installed')",
                params![
                    DESKTOP_ALL_ACCESS as i64,
                    trustee_sid,
                    vec![1u8, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0],
                    vec![1u8, 1, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0],
                    vec![0x55u8; 32],
                ],
            )
            .unwrap();
        let exact_sid = vec![1u8, 1, 0, 0, 0, 0, 0, 5, 44, 0, 0, 0];
        assert!(has_legacy_unresolved_desktop_ace(
            &journal,
            "Default",
            &exact_sid,
            DESKTOP_ALL_ACCESS,
        )
        .unwrap());
        assert_eq!(
            guard_legacy_unresolved_desktop_ace_write(
                &journal,
                "desktop",
                "Default",
                &exact_sid,
                DESKTOP_ALL_ACCESS,
            ),
            Err(BrokerFault::Denied)
        );
        assert_eq!(
            guard_legacy_unresolved_desktop_ace_write(
                &journal,
                "desktop",
                "default",
                &exact_sid,
                DESKTOP_ALL_ACCESS,
            ),
            Err(BrokerFault::Denied)
        );
        assert_eq!(
            guard_legacy_unresolved_desktop_ace_write(
                &journal,
                "desktop",
                "OtherDesktop",
                &exact_sid,
                DESKTOP_ALL_ACCESS,
            ),
            Ok(())
        );
        assert!(!has_legacy_unresolved_desktop_ace(
            &journal,
            "OtherDesktop",
            &exact_sid,
            DESKTOP_ALL_ACCESS,
        )
        .unwrap());
        assert_eq!(
            guard_legacy_unresolved_desktop_ace_write(
                &journal,
                "desktop",
                "Default",
                &exact_sid,
                DESKTOP_ALL_ACCESS - 1,
            ),
            Ok(())
        );
        assert!(!has_legacy_unresolved_desktop_ace(
            &journal,
            "Default",
            &exact_sid,
            DESKTOP_ALL_ACCESS - 1,
        )
        .unwrap());
        let remaining: i64 = journal
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM window_object_ace_ownership WHERE identity_state='legacy_unresolved'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(remaining, 1, "lookup must not claim or mutate legacy rows");
    }

    #[test]
    fn stale_station_scan_includes_resolved_desktop_parent_without_station_ace_row() {
        let journal = test_ace_journal();
        let metadata = WindowObjectMetadata {
            owner_sid: vec![1u8, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0],
            group_sid: vec![1u8, 1, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0],
            dacl_hash: [0x33; 32],
        };
        let trustee_sid = vec![1u8, 1, 0, 0, 0, 0, 0, 5, 44, 0, 0, 0];
        persist_pending_ace(
            &journal,
            "desktop",
            "Service-0x0-desktop-only$",
            "Default",
            &trustee_sid,
            DESKTOP_ALL_ACCESS,
            &metadata,
        )
        .unwrap();
        journal
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO window_object_ace_ownership(object_kind,object_name,parent_station_name,identity_state,ace_type,ace_flags,access_mask,trustee_sid,owner_sid,group_sid,baseline_dacl_sha256,ownership_state) VALUES('desktop','Default','','legacy_unresolved',0,0,?1,?2,?3,?4,?5,'pending')",
                params![
                    DESKTOP_ALL_ACCESS as i64,
                    vec![1u8, 1, 0, 0, 0, 0, 0, 5, 45, 0, 0, 0],
                    metadata.owner_sid,
                    metadata.group_sid,
                    metadata.dacl_hash.as_slice(),
                ],
            )
            .unwrap();
        let names = resolved_parent_station_names(&journal.lock().unwrap()).unwrap();
        assert_eq!(names, vec!["Service-0x0-desktop-only$".to_string()]);
    }

    #[test]
    fn distinct_allow_ace_builder_preserves_existing_entries_byte_for_byte() {
        let existing_sid = [1u8, 1, 0, 0, 0, 0, 0, 5, 10, 0, 0, 0];
        let granted_sid = [1u8, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0];
        let mut source_storage = vec![0u64; 128];
        let source = source_storage.as_mut_ptr().cast::<ACL>();
        assert_ne!(unsafe { InitializeAcl(source, 1024, ACL_REVISION) }, 0);
        assert_ne!(
            unsafe {
                AddAccessAllowedAceEx(
                    source,
                    ACL_REVISION,
                    1,
                    0x1234,
                    existing_sid.as_ptr().cast_mut().cast(),
                )
            },
            0
        );
        let mut old_ace = null_mut();
        assert_ne!(unsafe { GetAce(source, 0, &mut old_ace) }, 0);
        let old_header = unsafe { &*old_ace.cast::<ACE_HEADER>() };
        let old_bytes = unsafe {
            std::slice::from_raw_parts(old_ace.cast::<u8>(), usize::from(old_header.AceSize))
                .to_vec()
        };

        let mut updated_storage =
            build_dacl_with_distinct_allow_ace(source, &granted_sid, 0x5678).unwrap();
        let updated = updated_storage.as_mut_ptr().cast::<ACL>();
        let mut information = ACL_SIZE_INFORMATION {
            AceCount: 0,
            AclBytesInUse: 0,
            AclBytesFree: 0,
        };
        assert_ne!(
            unsafe {
                GetAclInformation(
                    updated,
                    (&mut information as *mut ACL_SIZE_INFORMATION).cast(),
                    size_of::<ACL_SIZE_INFORMATION>() as u32,
                    AclSizeInformation,
                )
            },
            0
        );
        assert_eq!(information.AceCount, 2);
        let mut preserved = null_mut();
        assert_ne!(unsafe { GetAce(updated, 0, &mut preserved) }, 0);
        let preserved_header = unsafe { &*preserved.cast::<ACE_HEADER>() };
        let preserved_bytes = unsafe {
            std::slice::from_raw_parts(
                preserved.cast::<u8>(),
                usize::from(preserved_header.AceSize),
            )
        };
        assert_eq!(preserved_bytes, old_bytes);
        assert!(dacl_has_exact_allow(updated, &existing_sid, 0x1234, 1).unwrap());
        assert!(dacl_has_exact_allow(updated, &granted_sid, 0x5678, 0).unwrap());
    }

    #[test]
    fn window_ace_journal_records_pending_then_installed_with_identity_metadata() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(WINDOW_OBJECT_ACE_OWNERSHIP_SCHEMA)
            .unwrap();
        let journal = Arc::new(Mutex::new(connection));
        let owner_sid = vec![1u8, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0];
        let group_sid = vec![1u8, 1, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0];
        let trustee_sid = vec![1u8, 1, 0, 0, 0, 0, 0, 5, 44, 0, 0, 0];
        let metadata = WindowObjectMetadata {
            owner_sid: owner_sid.clone(),
            group_sid: group_sid.clone(),
            dacl_hash: [0x5a; 32],
        };
        persist_pending_ace(
            &journal,
            "desktop",
            "WinSta0",
            "Default",
            &trustee_sid,
            DESKTOP_ALL_ACCESS,
            &metadata,
        )
        .unwrap();
        assert_eq!(
            journaled_ace_state(
                &journal,
                "desktop",
                "WinSta0",
                "Default",
                &trustee_sid,
                DESKTOP_ALL_ACCESS
            )
            .unwrap(),
            Some((
                "pending".to_string(),
                owner_sid.clone(),
                group_sid.clone(),
                vec![0x5a; 32]
            ))
        );
        set_ace_installed(
            &journal,
            "desktop",
            "WinSta0",
            "Default",
            &trustee_sid,
            DESKTOP_ALL_ACCESS,
        )
        .unwrap();
        assert_eq!(
            journaled_ace_state(
                &journal,
                "desktop",
                "WinSta0",
                "Default",
                &trustee_sid,
                DESKTOP_ALL_ACCESS
            )
            .unwrap()
            .unwrap()
            .0,
            "installed"
        );
    }

    #[test]
    fn journaled_dacl_verifier_accepts_only_baseline_plus_installed_aces() {
        let trustee_sid = [1u8, 1, 0, 0, 0, 0, 0, 5, 44, 0, 0, 0];
        let mut baseline_storage = vec![0u64; 128];
        let baseline_dacl = baseline_storage.as_mut_ptr().cast::<ACL>();
        assert_ne!(
            unsafe { InitializeAcl(baseline_dacl, 1024, ACL_REVISION) },
            0
        );
        let metadata = WindowObjectMetadata {
            owner_sid: vec![1u8, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0],
            group_sid: vec![1u8, 1, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0],
            dacl_hash: sha256_acl(baseline_dacl).unwrap(),
        };
        let mut installed_storage =
            build_dacl_with_distinct_allow_ace(baseline_dacl, &trustee_sid, DESKTOP_ALL_ACCESS)
                .unwrap();
        let installed_dacl = installed_storage.as_mut_ptr().cast::<ACL>();

        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(WINDOW_OBJECT_ACE_OWNERSHIP_SCHEMA)
            .unwrap();
        let journal = Arc::new(Mutex::new(connection));
        persist_pending_ace(
            &journal,
            "desktop",
            "WinSta0",
            "Default",
            &trustee_sid,
            DESKTOP_ALL_ACCESS,
            &metadata,
        )
        .unwrap();
        set_ace_installed(
            &journal,
            "desktop",
            "WinSta0",
            "Default",
            &trustee_sid,
            DESKTOP_ALL_ACCESS,
        )
        .unwrap();
        verify_dacl_is_baseline_plus_installed_aces(
            &journal,
            "desktop",
            "WinSta0",
            "Default",
            installed_dacl,
            &metadata,
        )
        .unwrap();

        let unrelated_sid = [1u8, 1, 0, 0, 0, 0, 0, 5, 45, 0, 0, 0];
        let mut modified_storage =
            build_dacl_with_distinct_allow_ace(installed_dacl, &unrelated_sid, DESKTOP_ALL_ACCESS)
                .unwrap();
        assert!(verify_dacl_is_baseline_plus_installed_aces(
            &journal,
            "desktop",
            "WinSta0",
            "Default",
            modified_storage.as_mut_ptr().cast::<ACL>(),
            &metadata,
        )
        .is_err());
    }

    #[test]
    fn current_manager_cleanup_removes_only_tracked_ace_and_preserves_baseline() {
        let tracked_sid = [1u8, 1, 0, 0, 0, 0, 0, 5, 44, 0, 0, 0];
        let other_sid = [1u8, 1, 0, 0, 0, 0, 0, 5, 45, 0, 0, 0];
        let mut baseline_storage = empty_test_acl();
        let baseline_dacl = baseline_storage.as_mut_ptr().cast::<ACL>();
        let metadata = test_window_object_metadata(baseline_dacl);
        let mut with_tracked =
            build_dacl_with_distinct_allow_ace(baseline_dacl, &tracked_sid, DESKTOP_ALL_ACCESS)
                .unwrap();
        let mut with_both = build_dacl_with_distinct_allow_ace(
            with_tracked.as_mut_ptr().cast::<ACL>(),
            &other_sid,
            DESKTOP_ALL_ACCESS,
        )
        .unwrap();
        let journal = test_ace_journal();
        for sid in [&tracked_sid[..], &other_sid[..]] {
            persist_pending_ace(
                &journal,
                "desktop",
                "WinSta0",
                "Default",
                sid,
                DESKTOP_ALL_ACCESS,
                &metadata,
            )
            .unwrap();
            set_ace_installed(
                &journal,
                "desktop",
                "WinSta0",
                "Default",
                sid,
                DESKTOP_ALL_ACCESS,
            )
            .unwrap();
        }
        let dacl = with_both.as_mut_ptr().cast::<ACL>();
        verify_dacl_is_baseline_plus_installed_aces(
            &journal, "desktop", "WinSta0", "Default", dacl, &metadata,
        )
        .unwrap();

        let key = CurrentAceObjectKey {
            object_kind: CurrentAceObjectKind::Desktop,
            parent_station_name: "WinSta0".to_owned(),
            object_name: "Default".to_owned(),
        };
        let tracked = BTreeSet::from([CurrentAceTuple {
            access_mask: DESKTOP_ALL_ACCESS,
            trustee_sid: tracked_sid.to_vec(),
        }]);
        let (cleanup_rows, indices) =
            mark_tracked_ace_rows_cleanup_pending(&journal, &key, &tracked, &metadata, dacl)
                .unwrap();
        assert_eq!(cleanup_rows.len(), 1);
        assert_eq!(indices.len(), 1);
        assert_eq!(
            journaled_ace_state(
                &journal,
                "desktop",
                "WinSta0",
                "Default",
                &tracked_sid,
                DESKTOP_ALL_ACCESS,
            )
            .unwrap()
            .unwrap()
            .0,
            "cleanup_pending"
        );

        let mut cleaned_storage = build_dacl_without_ace_indices(dacl, &indices).unwrap();
        let cleaned = cleaned_storage.as_mut_ptr().cast::<ACL>();
        assert!(!dacl_has_exact_allow(cleaned, &tracked_sid, DESKTOP_ALL_ACCESS, 0).unwrap());
        assert!(dacl_has_exact_allow(cleaned, &other_sid, DESKTOP_ALL_ACCESS, 0).unwrap());
        verify_dacl_after_current_manager_cleanup(
            &journal,
            &key,
            &tracked,
            &cleanup_rows,
            cleaned,
            &metadata,
            &metadata,
        )
        .unwrap();
        delete_current_cleanup_pending_rows(&journal, &key, &cleanup_rows).unwrap();
        verify_dacl_is_baseline_plus_installed_aces(
            &journal, "desktop", "WinSta0", "Default", cleaned, &metadata,
        )
        .unwrap();
        assert!(journaled_ace_state(
            &journal,
            "desktop",
            "WinSta0",
            "Default",
            &tracked_sid,
            DESKTOP_ALL_ACCESS,
        )
        .unwrap()
        .is_none());
        assert_eq!(
            journaled_ace_state(
                &journal,
                "desktop",
                "WinSta0",
                "Default",
                &other_sid,
                DESKTOP_ALL_ACCESS,
            )
            .unwrap()
            .unwrap()
            .0,
            "installed",
            "untracked installed ACE ownership remains untouched"
        );
    }

    fn empty_test_acl() -> Vec<u64> {
        let mut storage = vec![0u64; 128];
        let acl = storage.as_mut_ptr().cast::<ACL>();
        assert_ne!(unsafe { InitializeAcl(acl, 1024, ACL_REVISION) }, 0);
        storage
    }

    fn test_ace_journal() -> Arc<Mutex<Connection>> {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(WINDOW_OBJECT_ACE_OWNERSHIP_SCHEMA)
            .unwrap();
        Arc::new(Mutex::new(connection))
    }

    fn test_window_object_metadata(dacl: *mut ACL) -> WindowObjectMetadata {
        WindowObjectMetadata {
            owner_sid: vec![1u8, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0],
            group_sid: vec![1u8, 1, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0],
            dacl_hash: sha256_acl(dacl).unwrap(),
        }
    }

    #[test]
    fn pending_ace_present_after_crash_is_promoted_when_dacl_matches() {
        let trustee_sid = [1u8, 1, 0, 0, 0, 0, 0, 5, 44, 0, 0, 0];
        let mut baseline_storage = empty_test_acl();
        let baseline = baseline_storage.as_mut_ptr().cast::<ACL>();
        let metadata = test_window_object_metadata(baseline);
        let mut changed_storage =
            build_dacl_with_distinct_allow_ace(baseline, &trustee_sid, DESKTOP_ALL_ACCESS).unwrap();
        let changed = changed_storage.as_mut_ptr().cast::<ACL>();
        let journal = test_ace_journal();
        persist_pending_ace(
            &journal,
            "desktop",
            "WinSta0",
            "Default",
            &trustee_sid,
            DESKTOP_ALL_ACCESS,
            &metadata,
        )
        .unwrap();

        verify_dacl_is_baseline_plus_installed_aces(
            &journal, "desktop", "WinSta0", "Default", changed, &metadata,
        )
        .unwrap();
        assert_eq!(
            journaled_ace_state(
                &journal,
                "desktop",
                "WinSta0",
                "Default",
                &trustee_sid,
                DESKTOP_ALL_ACCESS,
            )
            .unwrap()
            .unwrap()
            .0,
            "installed"
        );
    }

    #[test]
    fn pending_ace_absent_after_crash_is_deleted_when_baseline_matches() {
        let trustee_sid = [1u8, 1, 0, 0, 0, 0, 0, 5, 44, 0, 0, 0];
        let mut baseline_storage = empty_test_acl();
        let baseline = baseline_storage.as_mut_ptr().cast::<ACL>();
        let metadata = test_window_object_metadata(baseline);
        let journal = test_ace_journal();
        persist_pending_ace(
            &journal,
            "desktop",
            "WinSta0",
            "Default",
            &trustee_sid,
            DESKTOP_ALL_ACCESS,
            &metadata,
        )
        .unwrap();

        verify_dacl_is_baseline_plus_installed_aces(
            &journal, "desktop", "WinSta0", "Default", baseline, &metadata,
        )
        .unwrap();
        assert!(journaled_ace_state(
            &journal,
            "desktop",
            "WinSta0",
            "Default",
            &trustee_sid,
            DESKTOP_ALL_ACCESS,
        )
        .unwrap()
        .is_none());
    }

    #[test]
    fn pending_ace_recovery_fails_closed_on_dacl_mismatch() {
        let trustee_sid = [1u8, 1, 0, 0, 0, 0, 0, 5, 44, 0, 0, 0];
        let unrelated_sid = [1u8, 1, 0, 0, 0, 0, 0, 5, 45, 0, 0, 0];
        let mut baseline_storage = empty_test_acl();
        let baseline = baseline_storage.as_mut_ptr().cast::<ACL>();
        let metadata = test_window_object_metadata(baseline);
        let mut with_pending =
            build_dacl_with_distinct_allow_ace(baseline, &trustee_sid, DESKTOP_ALL_ACCESS).unwrap();
        let mut mismatched = build_dacl_with_distinct_allow_ace(
            with_pending.as_mut_ptr().cast::<ACL>(),
            &unrelated_sid,
            DESKTOP_ALL_ACCESS,
        )
        .unwrap();
        let journal = test_ace_journal();
        persist_pending_ace(
            &journal,
            "desktop",
            "WinSta0",
            "Default",
            &trustee_sid,
            DESKTOP_ALL_ACCESS,
            &metadata,
        )
        .unwrap();

        assert!(verify_dacl_is_baseline_plus_installed_aces(
            &journal,
            "desktop",
            "WinSta0",
            "Default",
            mismatched.as_mut_ptr().cast::<ACL>(),
            &metadata,
        )
        .is_err());
        assert_eq!(
            journaled_ace_state(
                &journal,
                "desktop",
                "WinSta0",
                "Default",
                &trustee_sid,
                DESKTOP_ALL_ACCESS
            )
            .unwrap()
            .unwrap()
            .0,
            "pending"
        );
    }

    #[test]
    fn pending_ace_recovery_fails_closed_on_duplicate_exact_aces() {
        let trustee_sid = [1u8, 1, 0, 0, 0, 0, 0, 5, 44, 0, 0, 0];
        let mut baseline_storage = empty_test_acl();
        let baseline = baseline_storage.as_mut_ptr().cast::<ACL>();
        let metadata = test_window_object_metadata(baseline);
        let mut one_ace =
            build_dacl_with_distinct_allow_ace(baseline, &trustee_sid, DESKTOP_ALL_ACCESS).unwrap();
        let mut duplicate = build_dacl_with_distinct_allow_ace(
            one_ace.as_mut_ptr().cast::<ACL>(),
            &trustee_sid,
            DESKTOP_ALL_ACCESS,
        )
        .unwrap();
        let journal = test_ace_journal();
        persist_pending_ace(
            &journal,
            "desktop",
            "WinSta0",
            "Default",
            &trustee_sid,
            DESKTOP_ALL_ACCESS,
            &metadata,
        )
        .unwrap();

        assert!(verify_dacl_is_baseline_plus_installed_aces(
            &journal,
            "desktop",
            "WinSta0",
            "Default",
            duplicate.as_mut_ptr().cast::<ACL>(),
            &metadata,
        )
        .is_err());
        assert_eq!(
            journaled_ace_state(
                &journal,
                "desktop",
                "WinSta0",
                "Default",
                &trustee_sid,
                DESKTOP_ALL_ACCESS
            )
            .unwrap()
            .unwrap()
            .0,
            "pending"
        );
    }

    #[test]
    fn valid_v1_workload_database_migrates_to_v4_without_changing_records_or_receipts() {
        let database = TestDatabase::new();
        let connection = Connection::open(&database.path).unwrap();
        connection
            .execute_batch(&format!(
                "{}; {}; {}; INSERT INTO workload_meta(singleton,store_revision) VALUES(1,7); PRAGMA user_version={};",
                WORKLOAD_META_SCHEMA,
                WORKLOAD_RECORDS_SCHEMA_V3,
                WORKLOAD_RECEIPTS_SCHEMA,
                WORKLOAD_SQLITE_SCHEMA_VERSION_V1,
            ))
            .unwrap();
        let digest = "a".repeat(64);
        connection
            .execute(
                "INSERT INTO workload_records(workload_id,owner,app_instance,session_id,workload_revision,backend,artifact_digest,desired_phase,observation,failure,admission_reservation_id) VALUES('legacy-workload','legacy-owner','legacy-app','legacy-session',1,'native_process',?1,'stopped','stopped',NULL,NULL)",
                [&digest],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO workload_receipts(owner,app_instance,session_id,request_id,operation,request_hash,store_revision,workload_revision) VALUES('legacy-owner','legacy-app','legacy-session','legacy-request','submit',?1,7,1)",
                [vec![7u8; 32]],
            )
            .unwrap();
        drop(connection);

        let manager = WindowsWorkloadProcessManager::open_sqlite(
            &database.path,
            NativeProcessLaunchRegistry::default(),
        )
        .unwrap();
        assert_eq!(manager.state.lock().unwrap().store_revision, 7);
        assert_eq!(
            manager
                .state
                .lock()
                .unwrap()
                .records
                .get("legacy-workload")
                .unwrap()
                .observation,
            PersistedObservation::Stopped
        );
        drop(manager);

        let connection = Connection::open(&database.path).unwrap();
        let version: i64 = connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, WORKLOAD_SQLITE_SCHEMA_VERSION);
        let workload_count: i64 = connection
            .query_row(
                "SELECT count(*) FROM workload_records WHERE workload_id='legacy-workload' AND artifact_digest=?1 AND desired_phase='stopped' AND observation='stopped'",
                [&digest],
                |row| row.get(0),
            )
            .unwrap();
        let receipt_count: i64 = connection
            .query_row(
                "SELECT count(*) FROM workload_receipts WHERE request_id='legacy-request' AND request_hash=?1 AND store_revision=7",
                [vec![7u8; 32]],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(workload_count, 1);
        assert_eq!(receipt_count, 1);
        assert_eq!(
            connection
                .query_row(
                    "SELECT count(*) FROM window_object_ace_ownership",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap(),
            0
        );
    }

    #[test]
    fn v3_migration_adds_nullable_named_job_identity_column() {
        let mut connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(&format!(
                "{}; {}; {}; {}; INSERT INTO workload_meta(singleton,store_revision) VALUES(1,1); PRAGMA user_version={};",
                WORKLOAD_META_SCHEMA,
                WORKLOAD_RECORDS_SCHEMA_V3,
                WORKLOAD_RECEIPTS_SCHEMA,
                WINDOW_OBJECT_ACE_OWNERSHIP_SCHEMA,
                WORKLOAD_SQLITE_SCHEMA_VERSION_V3,
            ))
            .unwrap();
        connection
            .execute(
                "INSERT INTO workload_records(workload_id,owner,app_instance,session_id,workload_revision,backend,artifact_digest,desired_phase,observation,failure,admission_reservation_id) VALUES('v3-stopped','owner','app','session',1,'native_process',?1,'stopped','stopped',NULL,NULL)",
                ["a".repeat(64)],
            )
            .unwrap();

        migrate_workload_database(&mut connection).unwrap();

        let version: i64 = connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        let job_name: Option<String> = connection
            .query_row(
                "SELECT job_name FROM workload_records WHERE workload_id='v3-stopped'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(version, WORKLOAD_SQLITE_SCHEMA_VERSION);
        assert_eq!(job_name, None);
    }

    #[test]
    fn v4_migration_adds_keeper_release_outbox() {
        let mut connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(&format!(
                "{}; {}; {}; {}; INSERT INTO workload_meta(singleton,store_revision) VALUES(1,1); PRAGMA user_version={};",
                WORKLOAD_META_SCHEMA,
                WORKLOAD_RECORDS_SCHEMA,
                WORKLOAD_RECEIPTS_SCHEMA,
                WINDOW_OBJECT_ACE_OWNERSHIP_SCHEMA,
                WORKLOAD_SQLITE_SCHEMA_VERSION_V4,
            ))
            .unwrap();

        migrate_workload_database(&mut connection).unwrap();

        let version: i64 = connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, WORKLOAD_SQLITE_SCHEMA_VERSION);
        let schema: String = connection
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='workload_keeper_releases'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            normalize_sql(&schema),
            normalize_sql(WORKLOAD_KEEPER_RELEASES_SCHEMA)
        );
    }

    #[test]
    fn keeper_release_outbox_transitions_preparing_to_pending_before_signal() {
        let mut connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(WORKLOAD_KEEPER_RELEASES_SCHEMA)
            .unwrap();
        let name = new_workload_job_name().unwrap();
        connection
            .execute(
                "INSERT INTO workload_keeper_releases(job_name,state) VALUES(?1,'preparing')",
                [&name],
            )
            .unwrap();

        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        enqueue_keeper_release(&transaction, &name).unwrap();
        transaction.commit().unwrap();
        drain_keeper_release_outbox(&mut connection, None).unwrap();

        let remaining: i64 = connection
            .query_row(
                "SELECT count(*) FROM workload_keeper_releases WHERE job_name=?1",
                [&name],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(remaining, 0);
    }

    #[test]
    fn startup_fails_closed_for_legacy_active_record_without_job_identity() {
        let mut connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(&format!(
                "{}; {}; {}; {}; {}; INSERT INTO workload_meta(singleton,store_revision) VALUES(1,1); PRAGMA user_version={};",
                WORKLOAD_META_SCHEMA,
                WORKLOAD_RECORDS_SCHEMA,
                WORKLOAD_RECEIPTS_SCHEMA,
                WINDOW_OBJECT_ACE_OWNERSHIP_SCHEMA,
                WORKLOAD_KEEPER_RELEASES_SCHEMA,
                WORKLOAD_SQLITE_SCHEMA_VERSION,
            ))
            .unwrap();
        connection
            .execute(
                "INSERT INTO workload_records(workload_id,owner,app_instance,session_id,workload_revision,backend,artifact_digest,desired_phase,observation,failure,admission_reservation_id) VALUES('legacy-active','owner','app','session',1,'native_process',?1,'running','active',NULL,NULL)",
                ["a".repeat(64)],
            )
            .unwrap();
        assert_eq!(
            recover_named_workload_jobs(&mut connection, None).unwrap_err(),
            BrokerFault::Unavailable
        );
    }

    #[test]
    fn startup_missing_named_job_fails_closed_without_mutation() {
        let mut connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(&format!(
                "{}; {}; {}; {}; {}; INSERT INTO workload_meta(singleton,store_revision) VALUES(1,1); PRAGMA user_version={};",
                WORKLOAD_META_SCHEMA,
                WORKLOAD_RECORDS_SCHEMA,
                WORKLOAD_RECEIPTS_SCHEMA,
                WINDOW_OBJECT_ACE_OWNERSHIP_SCHEMA,
                WORKLOAD_KEEPER_RELEASES_SCHEMA,
                WORKLOAD_SQLITE_SCHEMA_VERSION,
            ))
            .unwrap();
        let name = new_workload_job_name().unwrap();
        connection
            .execute(
                "INSERT INTO workload_records(workload_id,owner,app_instance,session_id,workload_revision,backend,artifact_digest,desired_phase,observation,failure,admission_reservation_id,job_name) VALUES('crashed-active','owner','app','session',1,'native_process',?1,'running','active',NULL,NULL,?2)",
                params!["a".repeat(64), name],
            )
            .unwrap();

        assert_eq!(
            recover_named_workload_jobs(&mut connection, None).unwrap_err(),
            BrokerFault::Unavailable
        );
        let (observation, job_name): (String, Option<String>) = connection
            .query_row(
                "SELECT observation,job_name FROM workload_records WHERE workload_id='crashed-active'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(observation, "active");
        assert_eq!(job_name.as_deref(), Some(name.as_str()));
    }

    #[test]
    fn startup_recovery_accepts_opened_empty_named_job() {
        let mut connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(&format!(
                "{}; {}; {}; {}; {}; INSERT INTO workload_meta(singleton,store_revision) VALUES(1,1); PRAGMA user_version={};",
                WORKLOAD_META_SCHEMA,
                WORKLOAD_RECORDS_SCHEMA,
                WORKLOAD_RECEIPTS_SCHEMA,
                WINDOW_OBJECT_ACE_OWNERSHIP_SCHEMA,
                WORKLOAD_KEEPER_RELEASES_SCHEMA,
                WORKLOAD_SQLITE_SCHEMA_VERSION,
            ))
            .unwrap();
        let name = new_workload_job_name().unwrap();
        let wide = name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        let job = unsafe { CreateJobObjectW(null(), wide.as_ptr()) };
        assert!(!job.is_null());
        connection
            .execute(
                "INSERT INTO workload_records(workload_id,owner,app_instance,session_id,workload_revision,backend,artifact_digest,desired_phase,observation,failure,admission_reservation_id,job_name) VALUES('empty-active','owner','app','session',1,'native_process',?1,'running','active',NULL,NULL,?2)",
                params!["a".repeat(64), name],
            )
            .unwrap();

        let markers = recover_named_workload_jobs(&mut connection, None).unwrap();

        assert!(markers.iter().any(|marker| {
            marker.contains("object=present")
                && marker.contains("active_processes_before=0")
                && marker.contains("terminated=false")
                && marker.contains("active_processes_after=0")
        }));
        let (observation, job_name): (String, Option<String>) = connection
            .query_row(
                "SELECT observation,job_name FROM workload_records WHERE workload_id='empty-active'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(observation, "lost");
        assert_eq!(job_name, None);
        unsafe { CloseHandle(job) };
    }

    #[test]
    fn startup_rejects_duplicate_named_job_identities_without_mutation() {
        let mut connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(&format!(
                "{}; {}; {}; {}; {}; INSERT INTO workload_meta(singleton,store_revision) VALUES(1,2); PRAGMA user_version={};",
                WORKLOAD_META_SCHEMA,
                WORKLOAD_RECORDS_SCHEMA,
                WORKLOAD_RECEIPTS_SCHEMA,
                WINDOW_OBJECT_ACE_OWNERSHIP_SCHEMA,
                WORKLOAD_KEEPER_RELEASES_SCHEMA,
                WORKLOAD_SQLITE_SCHEMA_VERSION,
            ))
            .unwrap();
        let name = new_workload_job_name().unwrap();
        for workload in ["duplicate-a", "duplicate-b"] {
            connection
                .execute(
                    "INSERT INTO workload_records(workload_id,owner,app_instance,session_id,workload_revision,backend,artifact_digest,desired_phase,observation,failure,admission_reservation_id,job_name) VALUES(?1,'owner','app','session',1,'native_process',?2,'running','active',NULL,NULL,?3)",
                    params![workload, "a".repeat(64), name],
                )
                .unwrap();
        }

        assert_eq!(
            recover_named_workload_jobs(&mut connection, None).unwrap_err(),
            BrokerFault::Unavailable
        );
        let untouched: i64 = connection
            .query_row(
                "SELECT count(*) FROM workload_records WHERE desired_phase='running' AND observation='active' AND job_name=?1",
                [name],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(untouched, 2);
    }

    #[test]
    fn malformed_v2_window_object_ownership_schema_is_rejected_without_repair() {
        let database = TestDatabase::new();
        let manager = WindowsWorkloadProcessManager::open_sqlite(
            &database.path,
            NativeProcessLaunchRegistry::default(),
        )
        .unwrap();
        drop(manager);
        let connection = Connection::open(&database.path).unwrap();
        connection
            .execute_batch(
                "DROP TABLE window_object_ace_ownership; CREATE TABLE window_object_ace_ownership(object_kind TEXT PRIMARY KEY);",
            )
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
        assert_eq!(version, WORKLOAD_SQLITE_SCHEMA_VERSION);
        let schema: String = connection
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='window_object_ace_ownership'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(schema.contains("object_kind TEXT PRIMARY KEY"));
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
        let registry = test_registry([("0".repeat(64), launch)]);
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
    fn unexpected_natural_process_tree_exit_is_observed_as_lost() {
        // Wine currently fails to signal Job Object handles after the final
        // process exits. Native Windows CI runs this assertion without this
        // environment variable; Wine runs use it to skip only this assertion.
        if std::env::var_os("OZMAOS_SKIP_WINE_JOB_EXIT_TEST").is_some() {
            eprintln!("skipping Job Object natural-exit assertion under Wine");
            return;
        }
        let launch = fixture_launch("natural_exit_child_fixture");
        let digest = digest_path(&launch.image);
        let registry = test_registry([(digest.clone(), launch)]);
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
            if observed.phase == WorkloadObservedPhase::Lost {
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
    fn active_process_limit_denies_descendant_creation() {
        if std::env::var_os("OZMAOS_SKIP_WINE_JOB_LIMIT_TESTS").is_some() {
            eprintln!("skipping Job Object active-process enforcement under Wine");
            return;
        }
        let mut launch = fixture_launch("active_process_limit_child_fixture");
        launch.resource_limits.active_process_limit = 1;
        let digest = digest_path(&launch.image);
        let registry = test_registry([(digest.clone(), launch)]);
        let mut manager = WindowsWorkloadProcessManager::new(registry);
        let session = test_session("owner-process-limit", "app-process-limit", "session");
        manager
            .submit(
                &session,
                "process-limit-submit",
                &WorkloadSubmitRequest {
                    workload_id: "process-limit".to_owned(),
                    expected_store_revision: 0,
                    backend: WorkloadBackend::NativeProcess,
                    artifact_digest: digest,
                },
            )
            .unwrap();
        let group = manager
            .state
            .lock()
            .unwrap()
            .records
            .get("process-limit")
            .unwrap()
            .process_group
            .clone()
            .unwrap();
        assert_eq!(
            unsafe { WaitForSingleObject(group.process.0, 30_000) },
            WAIT_OBJECT_0,
            "the fixture did not finish after its descendant was denied"
        );
        let mut exit_code = u32::MAX;
        assert_ne!(
            unsafe { GetExitCodeProcess(group.process.0, &mut exit_code) },
            0
        );
        assert_eq!(
            exit_code, 0,
            "the fixture reports failure if Windows permits the extra process"
        );
        wait_for_job_empty(group.job.0, std::time::Duration::from_secs(5))
            .expect("the Job Object should become empty after the fixture exits");
        assert_eq!(job_active_processes(group.job.0).unwrap(), 0);
    }

    fn run_cpu_limit_fixture(
        cpu_rate_basis_points: u32,
    ) -> (std::time::Duration, std::time::Duration) {
        let mut launch = fixture_launch("cpu_hard_cap_child_fixture");
        launch.resource_limits.cpu_rate_basis_points = cpu_rate_basis_points;
        let digest = digest_path(&launch.image);
        let registry = test_registry([(digest.clone(), launch)]);
        let mut manager = WindowsWorkloadProcessManager::new(registry);
        let session = test_session("owner-cpu-limit", "app-cpu-limit", "session-cpu-limit");
        manager
            .submit(
                &session,
                "cpu-limit-submit",
                &WorkloadSubmitRequest {
                    workload_id: format!("cpu-limit-{cpu_rate_basis_points}"),
                    expected_store_revision: 0,
                    backend: WorkloadBackend::NativeProcess,
                    artifact_digest: digest,
                },
            )
            .unwrap();
        let group = manager
            .state
            .lock()
            .unwrap()
            .records
            .get(&format!("cpu-limit-{cpu_rate_basis_points}"))
            .unwrap()
            .process_group
            .clone()
            .unwrap();
        let before = job_cpu_time(group.job.0).unwrap();
        let start = std::time::Instant::now();
        if unsafe { WaitForSingleObject(group.process.0, 15_000) } != WAIT_OBJECT_0 {
            let _ = unsafe { TerminateJobObject(group.job.0, 1) };
            let _ = unsafe { WaitForSingleObject(group.process.0, 30_000) };
            panic!("CPU fixture exceeded its bounded 15 second runtime");
        }
        let wall = start.elapsed();
        let after = job_cpu_time(group.job.0).unwrap();
        let mut exit_code = u32::MAX;
        assert_ne!(
            unsafe { GetExitCodeProcess(group.process.0, &mut exit_code) },
            0
        );
        assert_eq!(exit_code, 0, "CPU fixture child failed");
        (wall, after.saturating_sub(before))
    }

    fn job_cpu_time(job: HANDLE) -> Result<std::time::Duration, BrokerFault> {
        let mut accounting: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { zeroed() };
        if unsafe {
            QueryInformationJobObject(
                job,
                JobObjectBasicAccountingInformation,
                &mut accounting as *mut _ as *mut _,
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                null_mut(),
            )
        } == 0
        {
            return Err(last_error());
        }
        let ticks = (accounting.TotalUserTime + accounting.TotalKernelTime).max(0) as u64;
        Ok(std::time::Duration::from_nanos(ticks.saturating_mul(100)))
    }

    #[test]
    fn cpu_hard_cap_limits_job_time_against_uncapped_control() {
        if std::env::var_os("OZMAOS_SKIP_WINE_JOB_LIMIT_TESTS").is_some() {
            eprintln!("skipping CPU Job Object enforcement under Wine");
            return;
        }
        const CPU_CAP: u32 = 2_000;
        let processor_count = std::thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(1)
            .min(16);
        let (cap_wall, cap_cpu) = run_cpu_limit_fixture(CPU_CAP);
        let (control_wall, control_cpu) = run_cpu_limit_fixture(10_000);
        let cap_budget =
            f64::from(CPU_CAP) / 10_000.0 * processor_count as f64 * cap_wall.as_secs_f64();
        let control_budget = processor_count as f64 * control_wall.as_secs_f64();
        let control_ratio = control_cpu.as_secs_f64() / control_budget.max(0.001);
        if control_ratio < 0.5 {
            eprintln!(
                "CPU hard-cap measurement inconclusive: control used {:.2}s CPU over {:.2}s x {} CPUs (ratio {:.2}); capped run used {:.2}s CPU over {:.2}s",
                control_cpu.as_secs_f64(),
                control_wall.as_secs_f64(),
                processor_count,
                control_ratio,
                cap_cpu.as_secs_f64(),
                cap_wall.as_secs_f64(),
            );
            return;
        }
        let allowed = cap_budget * 1.30 + 0.25;
        assert!(
            cap_cpu.as_secs_f64() <= allowed,
            "CPU hard cap exceeded: observed {:.2}s CPU over {:.2}s; budget {:.2}s across {} logical CPUs (uncapped control {:.2}s over {:.2}s)",
            cap_cpu.as_secs_f64(),
            cap_wall.as_secs_f64(),
            cap_budget,
            processor_count,
            control_cpu.as_secs_f64(),
            control_wall.as_secs_f64(),
        );
        assert!(
            control_cpu.as_secs_f64() > cap_cpu.as_secs_f64(),
            "uncapped control did not exceed capped job CPU time: control {:.2}s, capped {:.2}s",
            control_cpu.as_secs_f64(),
            cap_cpu.as_secs_f64(),
        );
    }

    #[test]
    fn job_memory_limit_rejects_excess_commit_charge() {
        const ACCOUNTING_TOLERANCE_BYTES: u64 = 2 * 1024 * 1024;
        if std::env::var_os("OZMAOS_SKIP_WINE_JOB_LIMIT_TESTS").is_some() {
            eprintln!("skipping Job Object memory enforcement under Wine");
            return;
        }
        let mut launch = fixture_launch("job_memory_limit_child_fixture");
        launch.resource_limits.cpu_rate_basis_points = 10_000;
        launch.resource_limits.job_memory_limit_bytes = WindowsJobResourceLimits::MIN_MEMORY_BYTES;
        let digest = digest_path(&launch.image);
        let registry = test_registry([(digest.clone(), launch)]);
        let mut manager = WindowsWorkloadProcessManager::new(registry);
        let session = test_session(
            "owner-memory-limit",
            "app-memory-limit",
            "session-memory-limit",
        );
        manager
            .submit(
                &session,
                "memory-limit-submit",
                &WorkloadSubmitRequest {
                    workload_id: "memory-limit".to_owned(),
                    expected_store_revision: 0,
                    backend: WorkloadBackend::NativeProcess,
                    artifact_digest: digest,
                },
            )
            .unwrap();
        let group = manager
            .state
            .lock()
            .unwrap()
            .records
            .get("memory-limit")
            .unwrap()
            .process_group
            .clone()
            .unwrap();
        assert_eq!(
            unsafe { WaitForSingleObject(group.process.0, 15_000) },
            WAIT_OBJECT_0,
            "memory pressure fixture exceeded its bounded runtime"
        );
        let mut exit_code = u32::MAX;
        assert_ne!(
            unsafe { GetExitCodeProcess(group.process.0, &mut exit_code) },
            0
        );
        assert_eq!(
            exit_code, 0,
            "memory quota was not enforced by the child fixture"
        );
        let mut effective: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        assert_ne!(
            unsafe {
                QueryInformationJobObject(
                    group.job.0,
                    JobObjectExtendedLimitInformation,
                    &mut effective as *mut _ as *mut _,
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                    null_mut(),
                )
            },
            0
        );
        assert_eq!(
            effective.JobMemoryLimit as u64,
            WindowsJobResourceLimits::MIN_MEMORY_BYTES
        );
        assert!(
            effective.PeakJobMemoryUsed as u64
                <= effective.JobMemoryLimit as u64 + ACCOUNTING_TOLERANCE_BYTES,
            "peak job commit {} exceeded configured limit {} plus {} bytes of accounting tolerance",
            effective.PeakJobMemoryUsed,
            effective.JobMemoryLimit,
            ACCOUNTING_TOLERANCE_BYTES
        );
        assert!(
            effective.PeakJobMemoryUsed >= effective.JobMemoryLimit * 80 / 100,
            "memory denial occurred before the Job Object cap was approached: peak job commit {} of configured limit {}",
            effective.PeakJobMemoryUsed,
            effective.JobMemoryLimit
        );
    }

    #[test]
    fn blocked_submit_does_not_block_unrelated_get_and_retry_is_single_launch() {
        let launch = long_running_launch();
        let digest = digest_path(&launch.image);
        let mut manager =
            WindowsWorkloadProcessManager::new(test_registry([(digest.clone(), launch)]));
        let session = test_session(
            "owner-concurrency",
            "app-concurrency",
            "session-concurrency",
        );
        manager
            .submit(
                &session,
                "seed",
                &WorkloadSubmitRequest {
                    workload_id: "existing".to_owned(),
                    expected_store_revision: 0,
                    backend: WorkloadBackend::NativeProcess,
                    artifact_digest: digest.clone(),
                },
            )
            .unwrap();
        let gate = Arc::new(TestGate::default());
        *manager.test_hooks.image_gate.lock().unwrap() = Some(gate.clone());
        let request = WorkloadSubmitRequest {
            workload_id: "concurrent".to_owned(),
            expected_store_revision: 1,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: digest,
        };
        let first_session = session.clone();
        let mut first_manager = manager.clone();
        let first_request = request.clone();
        let first = std::thread::spawn(move || {
            first_manager.submit(&first_session, "same-id", &first_request)
        });
        if !gate.wait_entered(std::time::Duration::from_secs(10)) {
            gate.release();
            panic!("submit did not enter image gate");
        }
        let (read_tx, read_rx) = std::sync::mpsc::channel();
        let mut read_manager = manager.clone();
        let read_session = session.clone();
        std::thread::spawn(move || {
            let existing = read_manager.get(&read_session, "existing").unwrap();
            let starting = read_manager.get(&read_session, "concurrent").unwrap();
            let _ = read_tx.send((existing.observed.phase, starting.observed.phase));
        });
        let phases = match read_rx.recv_timeout(std::time::Duration::from_secs(2)) {
            Ok(phases) => phases,
            Err(error) => {
                gate.release();
                panic!("unrelated Gets did not complete during image hash: {error}");
            }
        };
        assert_eq!(phases.0, WorkloadObservedPhase::Running);
        assert_eq!(phases.1, WorkloadObservedPhase::Starting);
        assert_eq!(
            manager.submit(
                &session,
                "same-id",
                &WorkloadSubmitRequest {
                    artifact_digest: "0".repeat(64),
                    ..request.clone()
                }
            ),
            Err(BrokerFault::InvalidRequest)
        );
        assert_eq!(
            manager.submit(&session, "different-id", &request),
            Err(BrokerFault::Conflict)
        );
        let second_session = session.clone();
        let mut second_manager = manager.clone();
        let second_request = request.clone();
        let second = std::thread::spawn(move || {
            second_manager.submit(&second_session, "same-id", &second_request)
        });
        gate.release();
        let first_response = first.join().unwrap().unwrap();
        let second_response = second.join().unwrap().unwrap();
        assert_ne!(first_response.replayed, second_response.replayed);
        assert_eq!(
            manager
                .test_hooks
                .launch_count
                .load(std::sync::atomic::Ordering::SeqCst),
            2
        );
    }

    #[test]
    fn durable_sqlite_blocked_submit_does_not_block_get_and_replay_is_single_launch() {
        let database = TestDatabase::new();
        let launch = long_running_launch();
        let digest = digest_path(&launch.image);
        let registry = test_registry([(digest.clone(), launch)]);
        let mut manager =
            WindowsWorkloadProcessManager::open_sqlite(&database.path, registry.clone()).unwrap();
        let session = test_session(
            "owner-durable-concurrency",
            "app-durable-concurrency",
            "session-durable-concurrency",
        );
        manager
            .submit(
                &session,
                "durable-seed",
                &WorkloadSubmitRequest {
                    workload_id: "durable-existing".to_owned(),
                    expected_store_revision: 0,
                    backend: WorkloadBackend::NativeProcess,
                    artifact_digest: digest.clone(),
                },
            )
            .unwrap();
        let gate = Arc::new(TestGate::default());
        *manager.test_hooks.image_gate.lock().unwrap() = Some(gate.clone());
        let request = WorkloadSubmitRequest {
            workload_id: "durable-concurrent".to_owned(),
            expected_store_revision: 1,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: digest,
        };
        let first_session = session.clone();
        let mut first_manager = manager.clone();
        let first_request = request.clone();
        let first = std::thread::spawn(move || {
            first_manager.submit(&first_session, "durable-same-id", &first_request)
        });
        if !gate.wait_entered(std::time::Duration::from_secs(10)) {
            gate.release();
            panic!("durable Submit did not enter image gate");
        }
        let (read_tx, read_rx) = std::sync::mpsc::channel();
        let mut read_manager = manager.clone();
        let read_session = session.clone();
        let read = std::thread::spawn(move || {
            let existing = read_manager.get(&read_session, "durable-existing").unwrap();
            let starting = read_manager
                .get(&read_session, "durable-concurrent")
                .unwrap();
            let _ = read_tx.send((existing.observed.phase, starting.observed.phase));
        });
        let phases = match read_rx.recv_timeout(std::time::Duration::from_secs(2)) {
            Ok(phases) => phases,
            Err(error) => {
                gate.release();
                panic!("SQLite-backed Gets did not complete during image hash: {error}");
            }
        };
        read.join().unwrap();
        assert_eq!(phases.0, WorkloadObservedPhase::Running);
        assert_eq!(phases.1, WorkloadObservedPhase::Starting);
        assert_eq!(
            manager.submit(
                &session,
                "durable-same-id",
                &WorkloadSubmitRequest {
                    artifact_digest: "0".repeat(64),
                    ..request.clone()
                }
            ),
            Err(BrokerFault::InvalidRequest)
        );
        assert_eq!(
            manager.submit(&session, "durable-different-id", &request),
            Err(BrokerFault::Conflict)
        );
        let second_session = session.clone();
        let mut second_manager = manager.clone();
        let second_request = request.clone();
        let retry_wait_gate = Arc::new(TestGate::default());
        *manager
            .test_hooks
            .submit_reservation_wait_gate
            .lock()
            .unwrap() = Some(retry_wait_gate.clone());
        let second = std::thread::spawn(move || {
            second_manager.submit(&second_session, "durable-same-id", &second_request)
        });
        if !retry_wait_gate.wait_entered(std::time::Duration::from_secs(10)) {
            gate.release();
            panic!("exact Submit retry did not reach the in-flight reservation");
        }
        gate.release();
        let first_response = first.join().unwrap().unwrap();
        let second_response = second.join().unwrap().unwrap();
        assert_ne!(first_response.replayed, second_response.replayed);
        assert_eq!(
            manager
                .test_hooks
                .launch_count
                .load(std::sync::atomic::Ordering::SeqCst),
            2
        );
        assert!(
            manager
                .submit(&session, "durable-same-id", &request)
                .unwrap()
                .replayed
        );
        manager
            .stop(
                &session,
                "durable-stop-existing",
                &WorkloadStopRequest {
                    workload_id: "durable-existing".to_owned(),
                    expected_workload_revision: 1,
                },
            )
            .unwrap();
        manager
            .stop(
                &session,
                "durable-stop-concurrent",
                &WorkloadStopRequest {
                    workload_id: "durable-concurrent".to_owned(),
                    expected_workload_revision: 1,
                },
            )
            .unwrap();
        drop(manager);
        let mut reopened = WindowsWorkloadProcessManager::open_sqlite(&database.path, registry)
            .expect("reopen durable concurrency journal");
        assert!(
            reopened
                .submit(&session, "durable-same-id", &request)
                .unwrap()
                .replayed
        );
        let state = reopened.state.lock().unwrap();
        assert_eq!(state.store_revision, 4);
        assert_eq!(state.records.len(), 2);
        assert_eq!(state.replay.len(), 4);
    }

    #[test]
    fn concurrent_memory_submits_compare_and_swap_store_revision() {
        let launch = long_running_launch();
        let digest = digest_path(&launch.image);
        let mut manager =
            WindowsWorkloadProcessManager::new(test_registry([(digest.clone(), launch)]));
        let session = test_session("owner-cas", "app-cas", "session-cas");
        manager
            .submit(
                &session,
                "seed-cas",
                &WorkloadSubmitRequest {
                    workload_id: "cas-seed".to_owned(),
                    expected_store_revision: 0,
                    backend: WorkloadBackend::NativeProcess,
                    artifact_digest: digest.clone(),
                },
            )
            .unwrap();
        let gate = Arc::new(TestGate::default());
        *manager.test_hooks.image_gate.lock().unwrap() = Some(gate.clone());
        let make_request = |workload_id: &str| WorkloadSubmitRequest {
            workload_id: workload_id.to_owned(),
            expected_store_revision: 1,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: digest.clone(),
        };
        let mut first_manager = manager.clone();
        let first_session = session.clone();
        let first_request = make_request("cas-first");
        let first = std::thread::spawn(move || {
            first_manager.submit(&first_session, "cas-first-request", &first_request)
        });
        let mut second_manager = manager.clone();
        let second_session = session.clone();
        let second_request = make_request("cas-second");
        let second = std::thread::spawn(move || {
            second_manager.submit(&second_session, "cas-second-request", &second_request)
        });
        if !gate.wait_entered_count(2, std::time::Duration::from_secs(10)) {
            gate.release();
            panic!("both submissions did not reach the pre-hash barrier");
        }
        gate.release();
        let results = [first.join().unwrap(), second.join().unwrap()];
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| **result == Err(BrokerFault::Conflict))
                .count(),
            1
        );
        let state = manager.state.lock().unwrap();
        assert_eq!(state.store_revision, 2);
        assert_eq!(state.records.len(), 2);
    }

    #[test]
    fn durable_workload_receipt_cap_preserves_replay_and_denies_new_submit_after_reopen() {
        let database = TestDatabase::new();
        let registry = NativeProcessLaunchRegistry::new(std::iter::empty());
        let manager = WindowsWorkloadProcessManager::open_sqlite(&database.path, registry.clone())
            .expect("open workload journal");
        let session = test_session("owner-cap", "app-cap", "session-cap");
        let request = WorkloadSubmitRequest {
            workload_id: "cap-seed".into(),
            expected_store_revision: 0,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: "a".repeat(64),
        };
        let request_hash = request_hash("submit", &request).unwrap();
        {
            let mut journal = manager.journal.as_ref().unwrap().lock().unwrap();
            journal
                .execute(
                    "UPDATE workload_meta SET store_revision=1 WHERE singleton=1",
                    [],
                )
                .unwrap();
            journal
                .execute(
                    "INSERT INTO workload_records(workload_id,owner,app_instance,session_id,workload_revision,backend,artifact_digest,desired_phase,observation,failure,admission_reservation_id,job_name) \
                     VALUES('cap-seed','owner-cap','app-cap','session-cap',1,'native_process',?1,'stopped','stopped',NULL,NULL,NULL)",
                    [&request.artifact_digest],
                )
                .unwrap();
            journal
                .execute(
                    "INSERT INTO workload_receipts(owner,app_instance,session_id,request_id,operation,request_hash,store_revision,workload_revision) \
                     VALUES('owner-cap','app-cap','session-cap','cap-seed-request','submit',?1,1,1)",
                    [request_hash.as_slice()],
                )
                .unwrap();
            let fill = journal.transaction().unwrap();
            for index in 0..WORKLOAD_SQLITE_MAX_RECEIPTS - 1 {
                let request_id = format!("capacity-{index:04}");
                let hash = [(index % 251) as u8; 32];
                fill
                    .execute(
                        "INSERT INTO workload_receipts(owner,app_instance,session_id,request_id,operation,request_hash,store_revision,workload_revision) \
                         VALUES('owner-fill','app-fill','session-fill',?1,'submit',?2,1,1)",
                        params![request_id, hash.as_slice()],
                    )
                    .unwrap();
            }
            fill.commit().unwrap();
            assert_eq!(
                journal
                    .query_row("SELECT count(*) FROM workload_receipts", [], |row| row
                        .get::<_, i64>(0))
                    .unwrap(),
                WORKLOAD_SQLITE_MAX_RECEIPTS
            );
        }
        drop(manager);

        let mut reopened = WindowsWorkloadProcessManager::open_sqlite(&database.path, registry)
            .expect("reopen a full but valid workload journal");
        let replay = reopened
            .submit(&session, "cap-seed-request", &request)
            .expect("exact replay remains available at receipt capacity");
        assert!(replay.replayed);
        assert_eq!((replay.store_revision, replay.workload_revision), (1, 1));

        let new_request = WorkloadSubmitRequest {
            workload_id: "cap-new".into(),
            expected_store_revision: 1,
            ..request
        };
        assert_eq!(
            reopened.submit(&session, "cap-new-request", &new_request),
            Err(BrokerFault::ResourceExhausted)
        );
        let state = reopened.state.lock().unwrap();
        assert_eq!(state.store_revision, 1);
        assert_eq!(state.records.len(), 1);
        assert_eq!(state.replay.len(), WORKLOAD_SQLITE_MAX_RECEIPTS as usize);
    }

    #[test]
    fn active_workload_cap_counts_pending_starts_and_pending_stops() {
        let session = test_session("owner-active-cap", "app-active-cap", "session-active-cap");
        let binding = Binding::try_from(&session).unwrap();
        let mut starting_state = State::default();
        let starting_key = ReplayKey {
            binding: binding.clone(),
            request_id: "pending-start".to_owned(),
        };
        let starting_desired = WorkloadGetDesired {
            id: "pending-start-workload".to_owned(),
            revision: 1,
            backend: WorkloadBackend::NativeProcess,
            phase: WorkloadDesiredPhase::Running,
            artifact_digest: "d".repeat(64),
            requirements: WorkloadRequirements::default(),
            admission_reservation_id: None,
        };
        starting_state.reservations.insert(
            starting_key.clone(),
            Reservation {
                token: 1,
                key: starting_key,
                request_hash: [1; 32],
                workload_id: "pending-start-workload".to_owned(),
                binding: binding.clone(),
                phase: WorkloadObservedPhase::Starting,
                desired: Some(starting_desired),
                uncertain: false,
            },
        );
        assert_eq!(
            ensure_reservation_capacity(&starting_state, true, None, 1),
            Err(BrokerFault::ResourceExhausted),
            "a reserved Start must consume a workload slot before it commits"
        );

        let mut stopping_state = State::default();
        let workload_id = "pending-stop-workload".to_owned();
        stopping_state.records.insert(
            workload_id.clone(),
            Record {
                binding: binding.clone(),
                desired: WorkloadGetDesired {
                    id: workload_id.clone(),
                    revision: 1,
                    backend: WorkloadBackend::NativeProcess,
                    phase: WorkloadDesiredPhase::Running,
                    artifact_digest: "e".repeat(64),
                    requirements: WorkloadRequirements::default(),
                    admission_reservation_id: None,
                },
                process_group: None,
                observation: PersistedObservation::Active,
                transient_phase: Some(WorkloadObservedPhase::Stopping),
            },
        );
        let stopping_key = ReplayKey {
            binding: binding.clone(),
            request_id: "pending-stop".to_owned(),
        };
        stopping_state
            .reserved_workloads
            .insert(workload_id.clone(), stopping_key.clone());
        stopping_state.reservations.insert(
            stopping_key.clone(),
            Reservation {
                token: 2,
                key: stopping_key,
                request_hash: [2; 32],
                workload_id,
                binding,
                phase: WorkloadObservedPhase::Stopping,
                desired: None,
                uncertain: false,
            },
        );
        assert_eq!(
            ensure_reservation_capacity(&stopping_state, true, None, 1),
            Err(BrokerFault::ResourceExhausted),
            "an uncommitted Stop must not free a still-Running workload slot"
        );
    }

    #[test]
    fn reopened_active_workload_cap_counts_lost_running_records_after_policy_reduction() {
        let database = TestDatabase::new();
        let session = test_session(
            "owner-reduced-cap",
            "app-reduced-cap",
            "session-reduced-cap",
        );
        let first_registry = NativeProcessLaunchRegistry::default().with_max_active_workloads(4);
        let first = WindowsWorkloadProcessManager::open_sqlite(&database.path, first_registry)
            .expect("open workload journal under original policy");
        let job_name = new_workload_job_name().expect("allocate a valid fixture job name");
        let job_name_wide = job_name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        let retained_empty_job = unsafe { CreateJobObjectW(null(), job_name_wide.as_ptr()) };
        assert!(
            !retained_empty_job.is_null(),
            "create retained empty job: {:?}",
            last_error()
        );
        {
            let journal = first.journal.as_ref().unwrap().lock().unwrap();
            journal
                .execute(
                    "UPDATE workload_meta SET store_revision=1 WHERE singleton=1",
                    [],
                )
                .unwrap();
            journal
                .execute(
                    "INSERT INTO workload_records(workload_id,owner,app_instance,session_id,workload_revision,backend,artifact_digest,desired_phase,observation,failure,admission_reservation_id,job_name) \
                     VALUES('pre-policy-running','owner-reduced-cap','app-reduced-cap','session-reduced-cap',1,'native_process',?1,'running','active',NULL,NULL,?2)",
                    params!["a".repeat(64), job_name],
                )
                .unwrap();
        }
        drop(first);

        // A service restart may lower the host-owned limit. Recovery opens the
        // retained empty job, persists the workload as Lost, and clears its
        // job name, but its desired Running state still retains the slot.
        let reduced_registry = NativeProcessLaunchRegistry::default().with_max_active_workloads(1);
        let mut reopened =
            WindowsWorkloadProcessManager::open_sqlite(&database.path, reduced_registry)
                .expect("reopen workload journal under reduced policy");
        let recovered = reopened
            .get(&session, "pre-policy-running")
            .expect("recover prior desired-running record");
        assert_eq!(recovered.desired.phase, WorkloadDesiredPhase::Running);
        assert_eq!(recovered.observed.phase, WorkloadObservedPhase::Lost);
        let (persisted_observation, persisted_job_name): (String, Option<String>) = reopened
            .journal
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .query_row(
                "SELECT observation,job_name FROM workload_records WHERE workload_id='pre-policy-running'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(persisted_observation, "lost");
        assert_eq!(persisted_job_name, None);

        let candidate = WorkloadSubmitRequest {
            workload_id: "post-policy-candidate".to_owned(),
            expected_store_revision: 1,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: "b".repeat(64),
        };
        assert_eq!(
            reopened.submit(&session, "post-policy-request", &candidate),
            Err(BrokerFault::ResourceExhausted),
            "a desired-running Lost record must retain its slot after policy reduction"
        );
        {
            let state = reopened.state.lock().unwrap();
            assert_eq!(state.store_revision, 1);
            assert_eq!(state.records.len(), 1);
            assert!(state.records.contains_key("pre-policy-running"));
            assert!(!state.records.contains_key("post-policy-candidate"));
            assert!(state.replay.is_empty());
            assert!(state.reservations.is_empty());
        }
        assert_eq!(reopened.launch_count_for_test(), 0);

        let stopped = reopened
            .stop(
                &session,
                "release-reduced-cap-slot",
                &WorkloadStopRequest {
                    workload_id: "pre-policy-running".to_owned(),
                    expected_workload_revision: 1,
                },
            )
            .expect("authorized Stop releases the retained slot");
        assert_eq!(stopped.store_revision, 2);
        assert_eq!(stopped.workload_revision, 2);
        assert_eq!(
            reopened
                .get(&session, "pre-policy-running")
                .unwrap()
                .desired
                .phase,
            WorkloadDesiredPhase::Stopped
        );

        let replacement = WorkloadSubmitRequest {
            workload_id: "after-policy-stop".to_owned(),
            expected_store_revision: 2,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: "c".repeat(64),
        };
        let replacement_key = ReplayKey {
            binding: Binding::try_from(&session).unwrap(),
            request_id: "after-policy-stop-request".to_owned(),
        };
        assert!(matches!(
            reopened.reserve_submit(
                Binding::try_from(&session).unwrap(),
                replacement_key,
                request_hash("submit", &replacement).unwrap(),
                &replacement,
            ),
            Ok(ReservationDecision::Acquired(_))
        ));
        unsafe { CloseHandle(retained_empty_job) };
    }

    #[test]
    fn stopped_workload_id_cannot_be_resubmitted() {
        let session = test_session("owner-stopped-id", "app-stopped-id", "session-stopped-id");
        let binding = Binding::try_from(&session).unwrap();
        let manager = WindowsWorkloadProcessManager::new(
            NativeProcessLaunchRegistry::default().with_max_active_workloads(1),
        );
        let request = WorkloadSubmitRequest {
            workload_id: "stopped-id".to_owned(),
            expected_store_revision: 1,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: "f".repeat(64),
        };
        manager.state.lock().unwrap().records.insert(
            request.workload_id.clone(),
            Record {
                binding: binding.clone(),
                desired: WorkloadGetDesired {
                    id: request.workload_id.clone(),
                    revision: 2,
                    backend: WorkloadBackend::NativeProcess,
                    phase: WorkloadDesiredPhase::Stopped,
                    artifact_digest: request.artifact_digest.clone(),
                    requirements: WorkloadRequirements::default(),
                    admission_reservation_id: None,
                },
                process_group: None,
                observation: PersistedObservation::Stopped,
                transient_phase: None,
            },
        );
        let key = ReplayKey {
            binding: binding.clone(),
            request_id: "new-submit".to_owned(),
        };
        assert!(
            matches!(
                manager.reserve_submit(
                    binding,
                    key,
                    request_hash("submit", &request).unwrap(),
                    &request,
                ),
                Err(BrokerFault::Conflict)
            ),
            "a new Submit for a stopped durable ID must be rejected before admission"
        );
        let state = manager.state.lock().unwrap();
        assert_eq!(state.store_revision, 0);
        assert_eq!(state.records.len(), 1);
        assert!(state.reservations.is_empty());
    }

    #[test]
    fn durable_workload_receipt_cap_reserves_stop_capacity_for_existing_workloads() {
        let database = TestDatabase::new();
        let registry = NativeProcessLaunchRegistry::new(std::iter::empty());
        let manager = WindowsWorkloadProcessManager::open_sqlite(&database.path, registry.clone())
            .expect("open workload journal");
        let session = test_session("owner-stop-cap", "app-stop-cap", "session-stop-cap");
        let submit = WorkloadSubmitRequest {
            workload_id: "stop-cap-seed".into(),
            expected_store_revision: 0,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: "b".repeat(64),
        };
        let submit_hash = request_hash("submit", &submit).unwrap();
        {
            let mut journal = manager.journal.as_ref().unwrap().lock().unwrap();
            journal
                .execute(
                    "UPDATE workload_meta SET store_revision=1 WHERE singleton=1",
                    [],
                )
                .unwrap();
            journal
                .execute(
                    "INSERT INTO workload_records(workload_id,owner,app_instance,session_id,workload_revision,backend,artifact_digest,desired_phase,observation,failure,admission_reservation_id,job_name) \
                     VALUES('stop-cap-seed','owner-stop-cap','app-stop-cap','session-stop-cap',1,'native_process',?1,'running','lost',NULL,NULL,NULL)",
                    [&submit.artifact_digest],
                )
                .unwrap();
            journal
                .execute(
                    "INSERT INTO workload_receipts(owner,app_instance,session_id,request_id,operation,request_hash,store_revision,workload_revision) \
                     VALUES('owner-stop-cap','app-stop-cap','session-stop-cap','stop-cap-submit','submit',?1,1,1)",
                    [submit_hash.as_slice()],
                )
                .unwrap();
            let fill = journal.transaction().unwrap();
            for index in 0..WORKLOAD_SQLITE_MAX_RECEIPTS - 1 {
                let request_id = format!("stop-cap-fill-{index:04}");
                let hash = [(index % 251) as u8; 32];
                fill
                    .execute(
                        "INSERT INTO workload_receipts(owner,app_instance,session_id,request_id,operation,request_hash,store_revision,workload_revision) \
                         VALUES('owner-fill','app-fill','session-fill',?1,'submit',?2,1,1)",
                        params![request_id, hash.as_slice()],
                    )
                    .unwrap();
            }
            fill.commit().unwrap();
        }
        drop(manager);

        let mut reopened = WindowsWorkloadProcessManager::open_sqlite(&database.path, registry)
            .expect("reopen full but valid workload journal");
        let stop = WorkloadStopRequest {
            workload_id: submit.workload_id.clone(),
            expected_workload_revision: 1,
        };
        let response = reopened
            .stop(&session, "stop-cap-stop", &stop)
            .expect("Stop has reserved receipt capacity at the Submit cap");
        assert_eq!(
            (response.store_revision, response.workload_revision),
            (2, 2)
        );
        assert_eq!(
            reopened
                .stop(&session, "stop-cap-stop", &stop)
                .expect("Stop retry replays its durable receipt"),
            WorkloadMutationResponse {
                replayed: true,
                ..response
            }
        );
        let state = reopened.state.lock().unwrap();
        assert_eq!(state.store_revision, 2);
        assert_eq!(
            state.records["stop-cap-seed"].desired.phase,
            WorkloadDesiredPhase::Stopped
        );
        assert_eq!(
            state.replay.len(),
            WORKLOAD_SQLITE_MAX_RECEIPTS as usize + 1
        );
    }

    #[test]
    fn durable_workload_record_cap_denies_new_submit_but_preserves_stop_replay_after_reopen() {
        let database = TestDatabase::new();
        let registry = NativeProcessLaunchRegistry::new(std::iter::empty());
        let manager = WindowsWorkloadProcessManager::open_sqlite(&database.path, registry.clone())
            .expect("open workload journal");
        let session = test_session("owner-record-cap", "app-record-cap", "session-record-cap");
        let submit = WorkloadSubmitRequest {
            workload_id: "record-cap-running".into(),
            expected_store_revision: 0,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: "c".repeat(64),
        };
        let submit_hash = request_hash("submit", &submit).unwrap();
        {
            let mut journal = manager.journal.as_ref().unwrap().lock().unwrap();
            journal
                .execute(
                    "UPDATE workload_meta SET store_revision=1 WHERE singleton=1",
                    [],
                )
                .unwrap();
            let fill = journal.transaction().unwrap();
            fill.execute(
                "INSERT INTO workload_records(workload_id,owner,app_instance,session_id,workload_revision,backend,artifact_digest,desired_phase,observation,failure,admission_reservation_id,job_name) \
                 VALUES(?1,'owner-record-cap','app-record-cap','session-record-cap',1,'native_process',?2,'running','lost',NULL,NULL,NULL)",
                params![submit.workload_id, submit.artifact_digest],
            )
            .unwrap();
            fill.execute(
                "INSERT INTO workload_receipts(owner,app_instance,session_id,request_id,operation,request_hash,store_revision,workload_revision) \
                 VALUES('owner-record-cap','app-record-cap','session-record-cap','record-cap-submit','submit',?1,1,1)",
                [submit_hash.as_slice()],
            )
            .unwrap();
            for index in 0..WORKLOAD_SQLITE_MAX_RECORDS - 1 {
                let workload_id = format!("record-cap-fill-{index:04}");
                fill.execute(
                    "INSERT INTO workload_records(workload_id,owner,app_instance,session_id,workload_revision,backend,artifact_digest,desired_phase,observation,failure,admission_reservation_id,job_name) \
                     VALUES(?1,'owner-fill','app-fill','session-fill',1,'native_process',?2,'stopped','stopped',NULL,NULL,NULL)",
                    params![workload_id, submit.artifact_digest],
                )
                .unwrap();
            }
            fill.commit().unwrap();
            assert_eq!(
                journal
                    .query_row("SELECT count(*) FROM workload_records", [], |row| row
                        .get::<_, i64>(0))
                    .unwrap(),
                WORKLOAD_SQLITE_MAX_RECORDS
            );
        }
        drop(manager);

        let mut reopened =
            WindowsWorkloadProcessManager::open_sqlite(&database.path, registry.clone())
                .expect("reopen journal at the workload-record cap");
        let replay = reopened
            .submit(&session, "record-cap-submit", &submit)
            .expect("exact Submit retry remains available at record capacity");
        assert!(replay.replayed);
        assert_eq!((replay.store_revision, replay.workload_revision), (1, 1));

        let new_submit = WorkloadSubmitRequest {
            workload_id: "record-cap-new".into(),
            expected_store_revision: 1,
            ..submit.clone()
        };
        assert_eq!(
            reopened.submit(&session, "record-cap-new-submit", &new_submit),
            Err(BrokerFault::ResourceExhausted)
        );
        {
            let state = reopened.state.lock().unwrap();
            assert_eq!(state.store_revision, 1);
            assert_eq!(state.records.len() as i64, WORKLOAD_SQLITE_MAX_RECORDS);
            assert_eq!(state.replay.len(), 1);
            assert!(!state.records.contains_key(&new_submit.workload_id));
        }

        let stop = WorkloadStopRequest {
            workload_id: submit.workload_id.clone(),
            expected_workload_revision: 1,
        };
        let stopped = reopened
            .stop(&session, "record-cap-stop", &stop)
            .expect("Stop remains available for an existing record at capacity");
        assert_eq!((stopped.store_revision, stopped.workload_revision), (2, 2));
        drop(reopened);

        let mut recovered = WindowsWorkloadProcessManager::open_sqlite(&database.path, registry)
            .expect("reopen after Stop at the workload-record cap");
        let replayed_stop = recovered
            .stop(&session, "record-cap-stop", &stop)
            .expect("exact Stop retry survives provider reopen");
        assert_eq!(
            replayed_stop,
            WorkloadMutationResponse {
                replayed: true,
                ..stopped
            }
        );
        let state = recovered.state.lock().unwrap();
        assert_eq!(state.store_revision, 2);
        assert_eq!(state.records.len() as i64, WORKLOAD_SQLITE_MAX_RECORDS);
        assert_eq!(
            state.records[&submit.workload_id].desired.phase,
            WorkloadDesiredPhase::Stopped
        );
        assert_eq!(state.replay.len(), 2);
    }

    #[test]
    fn stop_after_submit_commit_preserves_submit_response_revision_on_replay() {
        let launch = long_running_launch();
        let digest = digest_path(&launch.image);
        let mut manager =
            WindowsWorkloadProcessManager::new(test_registry([(digest.clone(), launch)]));
        let session = test_session("owner-revision", "app-revision", "session-revision");
        manager
            .submit(
                &session,
                "revision-seed",
                &WorkloadSubmitRequest {
                    workload_id: "revision-seed".to_owned(),
                    expected_store_revision: 0,
                    backend: WorkloadBackend::NativeProcess,
                    artifact_digest: digest.clone(),
                },
            )
            .unwrap();

        let gate = Arc::new(TestGate::default());
        *manager.test_hooks.submit_commit_gate.lock().unwrap() = Some(gate.clone());
        let replay_digest = digest.clone();
        let mut submit_manager = manager.clone();
        let submit_session = session.clone();
        let submit_request = WorkloadSubmitRequest {
            workload_id: "revision-new".to_owned(),
            expected_store_revision: 1,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: digest,
        };
        let submit = std::thread::spawn(move || {
            submit_manager.submit(&submit_session, "revision-new-request", &submit_request)
        });
        if !gate.wait_entered(std::time::Duration::from_secs(10)) {
            gate.release();
            panic!("submit did not reach the post-commit barrier");
        }

        manager
            .stop(
                &session,
                "revision-stop",
                &WorkloadStopRequest {
                    workload_id: "revision-seed".to_owned(),
                    expected_workload_revision: 1,
                },
            )
            .unwrap();
        gate.release();
        let first = submit.join().unwrap().unwrap();
        assert_eq!(first.store_revision, 2);
        let replay = manager
            .submit(
                &session,
                "revision-new-request",
                &WorkloadSubmitRequest {
                    workload_id: "revision-new".to_owned(),
                    expected_store_revision: 1,
                    backend: WorkloadBackend::NativeProcess,
                    artifact_digest: replay_digest,
                },
            )
            .unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.store_revision, first.store_revision);
        assert_eq!(manager.state.lock().unwrap().store_revision, 3);
    }

    #[test]
    fn blocked_stop_does_not_block_unrelated_get_and_exposes_stopping() {
        let launch = long_running_launch();
        let digest = digest_path(&launch.image);
        let mut manager =
            WindowsWorkloadProcessManager::new(test_registry([(digest.clone(), launch)]));
        let session = test_session(
            "owner-stop-concurrency",
            "app-stop-concurrency",
            "session-stop-concurrency",
        );
        for (id, request_id, revision) in [("stopping", "first", 0), ("unrelated", "second", 1)] {
            manager
                .submit(
                    &session,
                    request_id,
                    &WorkloadSubmitRequest {
                        workload_id: id.to_owned(),
                        expected_store_revision: revision,
                        backend: WorkloadBackend::NativeProcess,
                        artifact_digest: digest.clone(),
                    },
                )
                .unwrap();
        }
        let gate = Arc::new(TestGate::default());
        *manager.test_hooks.stop_gate.lock().unwrap() = Some(gate.clone());
        let mut stopping_manager = manager.clone();
        let stopping_session = session.clone();
        let stop = std::thread::spawn(move || {
            stopping_manager.stop(
                &stopping_session,
                "stop-id",
                &WorkloadStopRequest {
                    workload_id: "stopping".to_owned(),
                    expected_workload_revision: 1,
                },
            )
        });
        if !gate.wait_entered(std::time::Duration::from_secs(10)) {
            gate.release();
            panic!("stop did not enter effect gate");
        }
        let (read_tx, read_rx) = std::sync::mpsc::channel();
        let mut read_manager = manager.clone();
        let read_session = session.clone();
        std::thread::spawn(move || {
            let stopping = read_manager.get(&read_session, "stopping").unwrap();
            let unrelated = read_manager.get(&read_session, "unrelated").unwrap();
            let _ = read_tx.send((stopping.observed.phase, unrelated.observed.phase));
        });
        let phases = match read_rx.recv_timeout(std::time::Duration::from_secs(2)) {
            Ok(phases) => phases,
            Err(error) => {
                gate.release();
                panic!("unrelated Gets did not complete during stop: {error}");
            }
        };
        assert_eq!(phases.0, WorkloadObservedPhase::Stopping);
        assert_eq!(phases.1, WorkloadObservedPhase::Running);
        gate.release();
        stop.join().unwrap().unwrap();
    }

    #[test]
    fn durable_sqlite_blocked_stop_does_not_block_get_and_exact_retry_replays() {
        let database = TestDatabase::new();
        let launch = long_running_launch();
        let digest = digest_path(&launch.image);
        let registry = test_registry([(digest.clone(), launch)]);
        let mut manager =
            WindowsWorkloadProcessManager::open_sqlite(&database.path, registry.clone()).unwrap();
        let session = test_session(
            "owner-durable-stop",
            "app-durable-stop",
            "session-durable-stop",
        );
        for (id, request_id, revision) in [
            ("durable-stopping", "durable-first", 0),
            ("durable-unrelated", "durable-second", 1),
        ] {
            manager
                .submit(
                    &session,
                    request_id,
                    &WorkloadSubmitRequest {
                        workload_id: id.to_owned(),
                        expected_store_revision: revision,
                        backend: WorkloadBackend::NativeProcess,
                        artifact_digest: digest.clone(),
                    },
                )
                .unwrap();
        }
        let gate = Arc::new(TestGate::default());
        *manager.test_hooks.stop_gate.lock().unwrap() = Some(gate.clone());
        let stop_request = WorkloadStopRequest {
            workload_id: "durable-stopping".to_owned(),
            expected_workload_revision: 1,
        };
        let stopping_session = session.clone();
        let mut stopping_manager = manager.clone();
        let first_stop_request = stop_request.clone();
        let first_stop = std::thread::spawn(move || {
            stopping_manager.stop(&stopping_session, "durable-stop-id", &first_stop_request)
        });
        if !gate.wait_entered(std::time::Duration::from_secs(10)) {
            gate.release();
            panic!("durable Stop did not enter effect gate");
        }
        let (read_tx, read_rx) = std::sync::mpsc::channel();
        let mut read_manager = manager.clone();
        let read_session = session.clone();
        let read = std::thread::spawn(move || {
            let stopping = read_manager.get(&read_session, "durable-stopping").unwrap();
            let unrelated = read_manager
                .get(&read_session, "durable-unrelated")
                .unwrap();
            let _ = read_tx.send((stopping.observed.phase, unrelated.observed.phase));
        });
        let phases = match read_rx.recv_timeout(std::time::Duration::from_secs(2)) {
            Ok(phases) => phases,
            Err(error) => {
                gate.release();
                panic!("SQLite-backed Gets did not complete during Stop: {error}");
            }
        };
        read.join().unwrap();
        assert_eq!(phases.0, WorkloadObservedPhase::Stopping);
        assert_eq!(phases.1, WorkloadObservedPhase::Running);
        let retry_session = session.clone();
        let mut retry_manager = manager.clone();
        let retry_request = stop_request.clone();
        let retry_wait_gate = Arc::new(TestGate::default());
        *manager
            .test_hooks
            .stop_reservation_wait_gate
            .lock()
            .unwrap() = Some(retry_wait_gate.clone());
        let retry = std::thread::spawn(move || {
            retry_manager.stop(&retry_session, "durable-stop-id", &retry_request)
        });
        if !retry_wait_gate.wait_entered(std::time::Duration::from_secs(10)) {
            gate.release();
            panic!("exact Stop retry did not reach the in-flight reservation");
        }
        gate.release();
        let first_response = first_stop.join().unwrap().unwrap();
        let retry_response = retry.join().unwrap().unwrap();
        assert!(!first_response.replayed);
        assert!(retry_response.replayed);
        assert_eq!(
            (
                first_response.store_revision,
                first_response.workload_revision
            ),
            (3, 2)
        );
        manager
            .stop(
                &session,
                "durable-stop-unrelated",
                &WorkloadStopRequest {
                    workload_id: "durable-unrelated".to_owned(),
                    expected_workload_revision: 1,
                },
            )
            .unwrap();
        drop(manager);
        let mut reopened = WindowsWorkloadProcessManager::open_sqlite(&database.path, registry)
            .expect("reopen durable stop journal");
        assert!(
            reopened
                .stop(&session, "durable-stop-id", &stop_request)
                .unwrap()
                .replayed
        );
        let state = reopened.state.lock().unwrap();
        assert_eq!(state.store_revision, 4);
        assert_eq!(state.records.len(), 2);
        assert_eq!(state.replay.len(), 4);
    }

    #[test]
    fn durable_concurrent_stops_preserve_reserved_receipts_at_capacity_boundary() {
        let database = TestDatabase::new();
        let registry = NativeProcessLaunchRegistry::new(std::iter::empty());
        let manager = WindowsWorkloadProcessManager::open_sqlite(&database.path, registry.clone())
            .expect("open workload journal");
        let session = test_session(
            "owner-stop-boundary",
            "app-stop-boundary",
            "session-stop-boundary",
        );
        {
            let mut journal = manager.journal.as_ref().unwrap().lock().unwrap();
            journal
                .execute(
                    "UPDATE workload_meta SET store_revision=?1 WHERE singleton=1",
                    [WORKLOAD_SQLITE_MAX_TOTAL_RECEIPTS - 2],
                )
                .unwrap();
            journal
                .execute(
                    "INSERT INTO workload_records(workload_id,owner,app_instance,session_id,workload_revision,backend,artifact_digest,desired_phase,observation,failure,admission_reservation_id,job_name) \
                     VALUES('stop-boundary-a','owner-stop-boundary','app-stop-boundary','session-stop-boundary',1,'native_process',?1,'running','lost',NULL,NULL,NULL), \
                     ('stop-boundary-b','owner-stop-boundary','app-stop-boundary','session-stop-boundary',1,'native_process',?1,'running','lost',NULL,NULL,NULL)",
                    ["c".repeat(64)],
                )
                .unwrap();
            let fill = journal.transaction().unwrap();
            for index in 0..WORKLOAD_SQLITE_MAX_TOTAL_RECEIPTS - 2 {
                let request_id = format!("stop-boundary-fill-{index:05}");
                let hash = [(index % 251) as u8; 32];
                fill
                    .execute(
                        "INSERT INTO workload_receipts(owner,app_instance,session_id,request_id,operation,request_hash,store_revision,workload_revision) \
                         VALUES('owner-fill','app-fill','session-fill',?1,'submit',?2,1,1)",
                        params![request_id, hash.as_slice()],
                    )
                    .unwrap();
            }
            fill.commit().unwrap();
        }
        drop(manager);

        let manager = WindowsWorkloadProcessManager::open_sqlite(&database.path, registry.clone())
            .expect("open journal at the reserved Stop boundary");
        let gate = Arc::new(TestGate::default());
        *manager.test_hooks.stop_gate.lock().unwrap() = Some(gate.clone());
        let first_session = session.clone();
        let mut first_manager = manager.clone();
        let first = std::thread::spawn(move || {
            first_manager.stop(
                &first_session,
                "stop-boundary-a-request",
                &WorkloadStopRequest {
                    workload_id: "stop-boundary-a".to_owned(),
                    expected_workload_revision: 1,
                },
            )
        });
        if !gate.wait_entered(std::time::Duration::from_secs(10)) {
            gate.release();
            let first_result = first.join();
            panic!("first Stop did not reach effect gate: {first_result:?}");
        }
        let second_session = session.clone();
        let mut second_manager = manager.clone();
        let second = std::thread::spawn(move || {
            second_manager.stop(
                &second_session,
                "stop-boundary-b-request",
                &WorkloadStopRequest {
                    workload_id: "stop-boundary-b".to_owned(),
                    expected_workload_revision: 1,
                },
            )
        });
        if !gate.wait_entered_count(2, std::time::Duration::from_secs(10)) {
            gate.release();
            let first_result = first.join();
            let second_result = second.join();
            panic!("both Stops did not reserve capacity: {first_result:?}; {second_result:?}");
        }
        gate.release();
        let first_response = first.join().unwrap().expect("first reserved Stop commits");
        let second_response = second
            .join()
            .unwrap()
            .expect("second reserved Stop commits");
        let mut revisions = [
            first_response.store_revision,
            second_response.store_revision,
        ];
        revisions.sort_unstable();
        assert_eq!(
            revisions,
            [
                WORKLOAD_SQLITE_MAX_TOTAL_RECEIPTS as u64 - 1,
                WORKLOAD_SQLITE_MAX_TOTAL_RECEIPTS as u64
            ]
        );
        assert_eq!(first_response.workload_revision, 2);
        assert_eq!(second_response.workload_revision, 2);
        drop(manager);

        let mut reopened = WindowsWorkloadProcessManager::open_sqlite(&database.path, registry)
            .expect("reopen journal at the exact receipt limit");
        for (workload_id, request_id) in [
            ("stop-boundary-a", "stop-boundary-a-request"),
            ("stop-boundary-b", "stop-boundary-b-request"),
        ] {
            let record = reopened.get(&session, workload_id).unwrap();
            assert_eq!(record.desired.phase, WorkloadDesiredPhase::Stopped);
            assert_eq!(record.desired.revision, 2);
            assert!(
                reopened
                    .stop(
                        &session,
                        request_id,
                        &WorkloadStopRequest {
                            workload_id: workload_id.to_owned(),
                            expected_workload_revision: 1,
                        },
                    )
                    .unwrap()
                    .replayed
            );
        }
        let state = reopened.state.lock().unwrap();
        assert_eq!(
            state.store_revision,
            WORKLOAD_SQLITE_MAX_TOTAL_RECEIPTS as u64
        );
        assert_eq!(
            state.replay.len(),
            WORKLOAD_SQLITE_MAX_TOTAL_RECEIPTS as usize
        );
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
    fn candidate_launch_probe_uses_fixture_child_mode() {
        let line = candidate_launch_probe_command_line(&PathBuf::from(
            r"C:\Program Files\workload-fixture.exe",
        ));
        assert_eq!(
            String::from_utf16(&line[..line.len() - 1]).unwrap(),
            r#""C:\Program Files\workload-fixture.exe" "--child""#
        );
    }

    #[test]
    fn duplicate_registry_digests_are_denied() {
        let launch = long_running_launch();
        let duplicate = test_registry([("a".repeat(64), launch.clone()), ("a".repeat(64), launch)]);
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

    #[test]
    #[ignore = "launched as a contained child by the active-process limit test"]
    fn active_process_limit_child_fixture() {
        let system_root = std::env::var_os("SystemRoot").expect("Windows SystemRoot");
        let image = PathBuf::from(system_root).join("System32").join("ping.exe");
        assert!(image.is_file(), "the descendant fixture image must exist");
        let result = std::process::Command::new(image)
            .args(["-n", "30", "127.0.0.1"])
            .spawn();
        match result {
            Ok(mut child) => {
                let _ = child.kill();
                panic!("the Job Object active-process limit allowed a descendant");
            }
            Err(error) => {
                assert_eq!(
                    error.raw_os_error(),
                    Some(1816),
                    "expected ERROR_NOT_ENOUGH_QUOTA from the active-process limit"
                );
                eprintln!("descendant creation denied by active-process limit: {error}");
            }
        }
    }

    #[test]
    #[ignore = "launched as a contained child by the job memory-limit test"]
    fn job_memory_limit_child_fixture() {
        const CHUNK_BYTES: usize = 1024 * 1024;
        const PAGE_BYTES: usize = 4096;
        const MAX_COMMIT_BYTES: usize = 80 * 1024 * 1024;
        const MIN_COMMIT_BYTES: usize = 8 * 1024 * 1024;

        let mut allocations: Vec<*mut std::ffi::c_void> = Vec::new();
        let mut committed_bytes = 0usize;
        while committed_bytes < MAX_COMMIT_BYTES {
            let allocation = unsafe {
                VirtualAlloc(
                    null_mut(),
                    CHUNK_BYTES,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_READWRITE,
                )
            };
            if allocation.is_null() {
                let error = unsafe { GetLastError() };
                if committed_bytes < MIN_COMMIT_BYTES {
                    for allocation in allocations {
                        assert_ne!(unsafe { VirtualFree(allocation, 0, MEM_RELEASE) }, 0);
                    }
                    panic!(
                        "memory pressure fixture failed before useful allocation: committed={committed_bytes}, win32_error={error}"
                    );
                }
                eprintln!(
                    "job memory limit denied commit after {} bytes (Win32 error {error})",
                    committed_bytes
                );
                for allocation in allocations {
                    assert_ne!(unsafe { VirtualFree(allocation, 0, MEM_RELEASE) }, 0);
                }
                return;
            }

            let bytes = allocation.cast::<u8>();
            for offset in (0..CHUNK_BYTES).step_by(PAGE_BYTES) {
                unsafe { std::ptr::write_volatile(bytes.add(offset), 0xA5) };
            }
            allocations.push(allocation);
            committed_bytes += CHUNK_BYTES;
        }
        for allocation in allocations {
            assert_ne!(unsafe { VirtualFree(allocation, 0, MEM_RELEASE) }, 0);
        }
        panic!(
            "Job Object memory limit did not deny commit by {} bytes",
            MAX_COMMIT_BYTES
        );
    }

    #[test]
    #[ignore = "launched as a contained child by the CPU hard-cap test"]
    fn cpu_hard_cap_child_fixture() {
        let worker_count = std::thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(1)
            .min(16);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut workers = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let stop = stop.clone();
            workers.push(std::thread::spawn(move || {
                let mut value = 1u64;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    value = value.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    std::hint::black_box(value);
                }
            }));
        }
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_secs(6) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for worker in workers {
            worker.join().unwrap();
        }
    }
}
