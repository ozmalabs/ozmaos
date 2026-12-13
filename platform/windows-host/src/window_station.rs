//! Private per-workload WindowStation/Desktop creation.
//!
//! This module deliberately does not change the current launch path. It
//! provides an isolated primitive for native SCM experiments that compare a
//! private station/desktop with the inherited shared objects. The returned
//! handles must be retained for the lifetime of every workload launched onto
//! the objects.

// Creation is compiled only for the debug-only native experiment. Release
// builds retain the handle type in shared lifecycle structures, but do not
// construct private station/desktop objects yet.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, SetLastError, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, HANDLE,
};
use windows_sys::Win32::Security::{
    GetLengthSid, GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor, IsValidSid,
    SetSecurityDescriptorDacl, TokenUser, ACL, ACL_REVISION, SECURITY_ATTRIBUTES,
    SECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CloseWindowStation, CreateWindowStationW, GetUserObjectInformationW,
    OpenDesktopW, OpenWindowStationW, SetProcessWindowStation, HDESK, HWINSTA, UOI_NAME,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, OpenProcessToken,
};

static NEXT_OBJECT_ID: AtomicU64 = AtomicU64::new(1);
static PROCESS_STATION_SWITCH: OnceLock<Mutex<()>> = OnceLock::new();

const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const WINSTA_ALL_ACCESS_MASK: u32 = 0x000f_037f;
const DESKTOP_ALL_ACCESS_MASK: u32 = 0x000f_01ff;

/// A Windows API failure while constructing private user objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowStationError {
    pub operation: &'static str,
    pub win32_error: u32,
}

impl std::fmt::Display for WindowStationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} failed with Win32 error {}",
            self.operation, self.win32_error
        )
    }
}

impl std::error::Error for WindowStationError {}

fn last_error(operation: &'static str) -> WindowStationError {
    WindowStationError {
        operation,
        win32_error: unsafe { GetLastError() },
    }
}

/// Restore the service's prior station after a process-wide switch. Continuing
/// with the private station attached could redirect later USER object access,
/// so a second restoration failure is fatal to this diagnostic service process.
fn restore_process_window_station(
    inherited_station: HWINSTA,
    operation: &'static str,
) -> Result<(), WindowStationError> {
    if unsafe { SetProcessWindowStation(inherited_station) } != 0 {
        return Ok(());
    }
    let first_error = last_error(operation);
    if unsafe { SetProcessWindowStation(inherited_station) } != 0 {
        return Err(first_error);
    }
    std::process::abort();
}

/// Serializes setup that reads or changes the service process's current
/// WindowStation. Hold this through all station-dependent checks and through
/// `CreateProcessAsUserW` so another launch cannot observe the temporary
/// station switch used by `CreateDesktopW`.
pub struct ProcessWindowStationGuard {
    _guard: MutexGuard<'static, ()>,
}

pub fn lock_process_window_station() -> Result<ProcessWindowStationGuard, WindowStationError> {
    let guard = PROCESS_STATION_SWITCH
        .get_or_init(|| Mutex::new(()))
        .lock()
        .map_err(|_| WindowStationError {
            operation: "lock process window station switch",
            win32_error: 6,
        })?;
    Ok(ProcessWindowStationGuard { _guard: guard })
}

/// Owns one private station and desktop whose DACL admits both the current
/// service identity and the supplied restricted-token SID.
///
/// `desktop_binding()` returns the NUL-terminated UTF-16
/// `station-name\desktop-name` string suitable for `STARTUPINFOW.lpDesktop`.
/// Keep this value alive until all child processes using it have exited.
pub struct PrivateWindowObjects {
    desktop: OwnedDesktop,
    station: OwnedWindowStation,
    station_name: String,
    desktop_name: String,
    desktop_binding: Vec<u16>,
}

impl PrivateWindowObjects {
    /// Create objects while the caller holds the process station guard.
    ///
    /// The caller may keep the guard after this returns to serialize station
    /// queries and process creation against other private-station launches.
    #[cfg(debug_assertions)]
    pub fn create_locked(
        restricting_sid: &[u8],
        _guard: &ProcessWindowStationGuard,
    ) -> Result<Self, WindowStationError> {
        if restricting_sid.len() < 8 {
            return Err(WindowStationError {
                operation: "validate workload restricting SID",
                win32_error: 87,
            });
        }
        let subauthority_count = restricting_sid[1] as usize;
        let encoded_sid_length = 8usize.saturating_add(4usize.saturating_mul(subauthority_count));
        if subauthority_count > 15
            || encoded_sid_length > restricting_sid.len()
            || unsafe { IsValidSid(restricting_sid.as_ptr().cast_mut().cast()) } == 0
        {
            return Err(WindowStationError {
                operation: "validate workload restricting SID",
                win32_error: 87,
            });
        }
        let sid_length =
            unsafe { GetLengthSid(restricting_sid.as_ptr().cast_mut().cast()) } as usize;
        if sid_length == 0 || sid_length > restricting_sid.len() {
            return Err(WindowStationError {
                operation: "measure workload restricting SID",
                win32_error: 87,
            });
        }

        let service_sid = current_process_user_sid()?;
        let station_acl = AccessAcl::for_two_sids(
            &service_sid,
            &restricting_sid[..sid_length],
            WINSTA_ALL_ACCESS_MASK,
        )?;
        let (_station_descriptor, mut station_attributes) =
            security_attributes(station_acl.as_ptr())?;
        let desktop_acl = AccessAcl::for_two_sids(
            &service_sid,
            &restricting_sid[..sid_length],
            DESKTOP_ALL_ACCESS_MASK,
        )?;
        let (_desktop_descriptor, mut desktop_attributes) =
            security_attributes(desktop_acl.as_ptr())?;

        let desktop_name = unique_desktop_name();
        let desktop_wide = nul_terminated(&desktop_name);
        unsafe { SetLastError(0) };
        let station_handle = unsafe {
            CreateWindowStationW(
                // A non-administrator service account cannot supply a
                // WindowStation name. Let Windows assign the per-logon name,
                // then bind the child through the returned object's name.
                null(),
                0,
                WINSTA_ALL_ACCESS_MASK,
                &mut station_attributes,
            )
        };
        if station_handle.is_null() {
            return Err(last_error("CreateWindowStationW"));
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe { CloseWindowStation(station_handle) };
            return Err(WindowStationError {
                operation: "create unique private window station",
                win32_error: ERROR_ALREADY_EXISTS,
            });
        }
        let station = OwnedWindowStation(station_handle);
        let station_name = user_object_name(station.0)?;

        // CreateDesktopW uses the process window station. The switch is
        // process-wide, so module callers are serialized and the original
        // station is restored before returning. Callers must also ensure no
        // concurrent service code depends on the current process station.
        let inherited_station =
            unsafe { windows_sys::Win32::System::StationsAndDesktops::GetProcessWindowStation() };
        if inherited_station.is_null() {
            return Err(last_error("GetProcessWindowStation"));
        }
        if unsafe { SetProcessWindowStation(station.0) } == 0 {
            return Err(last_error("SetProcessWindowStation(private)"));
        }
        unsafe { SetLastError(0) };
        let desktop_handle = unsafe {
            create_desktop(
                desktop_wide.as_ptr(),
                DESKTOP_ALL_ACCESS_MASK,
                &mut desktop_attributes,
            )
        };
        let create_error = if desktop_handle.is_null() {
            Some(last_error("CreateDesktopW"))
        } else if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            Some(WindowStationError {
                operation: "create unique private desktop",
                win32_error: ERROR_ALREADY_EXISTS,
            })
        } else {
            None
        };
        if let Err(error) =
            restore_process_window_station(inherited_station, "SetProcessWindowStation(restore)")
        {
            if !desktop_handle.is_null() {
                unsafe { CloseDesktop(desktop_handle) };
            }
            return Err(error);
        }
        if let Some(error) = create_error {
            if !desktop_handle.is_null() {
                unsafe { CloseDesktop(desktop_handle) };
            }
            return Err(error);
        }
        let desktop = OwnedDesktop(desktop_handle);
        let mut desktop_binding = nul_terminated(&station_name);
        desktop_binding.pop();
        desktop_binding.push(b'\\' as u16);
        desktop_binding.extend(nul_terminated(&desktop_name));

        Ok(Self {
            desktop,
            station,
            station_name,
            desktop_name,
            desktop_binding,
        })
    }

    /// Close this workload's station and desktop, then prove both names are
    /// gone from the session namespace. The caller must first drain the
    /// workload Job Object and release all other `Arc` references.
    #[cfg(debug_assertions)]
    pub fn close_and_verify(self) -> Result<(String, String), WindowStationError> {
        let _guard = lock_process_window_station()?;
        let Self {
            desktop,
            station,
            station_name,
            desktop_name,
            desktop_binding: _,
        } = self;
        let desktop_close = desktop.close_checked("CloseDesktop(private)");
        let station_close = station.close_checked("CloseWindowStation(private)");
        desktop_close?;
        station_close?;

        let station_wide = nul_terminated(&station_name);
        let station =
            unsafe { OpenWindowStationW(station_wide.as_ptr(), 0, WINSTA_ALL_ACCESS_MASK) };
        if station.is_null() {
            let error = unsafe { GetLastError() };
            if error == ERROR_FILE_NOT_FOUND {
                return Ok((station_name, desktop_name));
            }
            return Err(WindowStationError {
                operation: "verify private window station absence",
                win32_error: error,
            });
        }
        let station = OwnedWindowStation(station);
        let inherited_station =
            unsafe { windows_sys::Win32::System::StationsAndDesktops::GetProcessWindowStation() };
        if inherited_station.is_null() {
            return Err(last_error("GetProcessWindowStation(verify restore target)"));
        }
        if unsafe { SetProcessWindowStation(station.0) } == 0 {
            return Err(last_error("SetProcessWindowStation(verify private)"));
        }
        let desktop_wide = nul_terminated(&desktop_name);
        let desktop = unsafe { OpenDesktopW(desktop_wide.as_ptr(), 0, 0, 0x0002_0000) };
        let desktop_error = if desktop.is_null() {
            Some(unsafe { GetLastError() })
        } else {
            None
        };
        let restore_error = restore_process_window_station(
            inherited_station,
            "SetProcessWindowStation(verify restore)",
        )
        .err();
        if !desktop.is_null() {
            unsafe { CloseDesktop(desktop) };
        }
        if let Some(error) = restore_error {
            return Err(error);
        }
        if desktop_error != Some(ERROR_FILE_NOT_FOUND) {
            return Err(WindowStationError {
                operation: "verify private desktop absence",
                win32_error: desktop_error.unwrap_or(183),
            });
        }
        station.close_checked("CloseWindowStation(verify)")?;

        let station =
            unsafe { OpenWindowStationW(station_wide.as_ptr(), 0, WINSTA_ALL_ACCESS_MASK) };
        if !station.is_null() {
            unsafe { CloseWindowStation(station) };
            return Err(WindowStationError {
                operation: "verify private window station absence after desktop probe",
                win32_error: 183,
            });
        }
        let error = unsafe { GetLastError() };
        if error != ERROR_FILE_NOT_FOUND {
            return Err(WindowStationError {
                operation: "verify private window station absence after desktop probe",
                win32_error: error,
            });
        }
        Ok((station_name, desktop_name))
    }

    pub fn station_handle(&self) -> HWINSTA {
        self.station.0
    }

    pub fn desktop_handle(&self) -> HDESK {
        self.desktop.0
    }

    #[cfg(debug_assertions)]
    pub fn station_name(&self) -> &str {
        &self.station_name
    }

    #[cfg(debug_assertions)]
    pub fn desktop_name(&self) -> &str {
        &self.desktop_name
    }

    pub fn desktop_binding(&self) -> &[u16] {
        &self.desktop_binding
    }
}

// HANDLE values are process-global kernel handles. Unique ownership is kept by
// the wrapper fields and the containing Arc prevents close racing a borrow.
unsafe impl Send for PrivateWindowObjects {}
unsafe impl Sync for PrivateWindowObjects {}

struct OwnedWindowStation(HWINSTA);

impl OwnedWindowStation {
    #[cfg(debug_assertions)]
    fn close_checked(mut self, operation: &'static str) -> Result<(), WindowStationError> {
        let handle = self.0;
        if unsafe { CloseWindowStation(handle) } == 0 {
            return Err(last_error(operation));
        }
        self.0 = null_mut();
        Ok(())
    }
}

impl Drop for OwnedWindowStation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseWindowStation(self.0) };
        }
    }
}

struct OwnedDesktop(HDESK);

impl OwnedDesktop {
    #[cfg(debug_assertions)]
    fn close_checked(mut self, operation: &'static str) -> Result<(), WindowStationError> {
        let handle = self.0;
        if unsafe { CloseDesktop(handle) } == 0 {
            return Err(last_error(operation));
        }
        self.0 = null_mut();
        Ok(())
    }
}

impl Drop for OwnedDesktop {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseDesktop(self.0) };
        }
    }
}

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

struct AccessAcl {
    storage: Vec<u64>,
}

impl AccessAcl {
    fn for_two_sids(
        service_sid: &[u8],
        restricting_sid: &[u8],
        mask: u32,
    ) -> Result<Self, WindowStationError> {
        let ace_size = |sid_length: usize| (size_of::<u32>() * 2 + sid_length + 3) & !3;
        let byte_length =
            size_of::<ACL>() + ace_size(service_sid.len()) + ace_size(restricting_sid.len());
        if byte_length > u16::MAX as usize {
            return Err(WindowStationError {
                operation: "size private user-object ACL",
                win32_error: 87,
            });
        }
        let mut storage = vec![0u64; byte_length.div_ceil(size_of::<u64>())];
        let acl = storage.as_mut_ptr().cast::<ACL>();
        if unsafe { InitializeAcl(acl, byte_length as u32, ACL_REVISION) } == 0 {
            return Err(last_error("InitializeAcl"));
        }
        for sid in [service_sid, restricting_sid] {
            if unsafe {
                windows_sys::Win32::Security::AddAccessAllowedAce(
                    acl,
                    ACL_REVISION,
                    mask,
                    sid.as_ptr().cast_mut().cast(),
                )
            } == 0
            {
                return Err(last_error("AddAccessAllowedAce"));
            }
        }
        Ok(Self { storage })
    }

    fn as_ptr(&self) -> *mut ACL {
        self.storage.as_ptr().cast_mut().cast()
    }
}

fn current_process_user_sid() -> Result<Vec<u8>, WindowStationError> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
        || token.is_null()
    {
        return Err(last_error("OpenProcessToken"));
    }
    let token = OwnedHandle(token);
    let mut required = 0;
    let _ = unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut required) };
    if required < size_of::<TOKEN_USER>() as u32 {
        return Err(WindowStationError {
            operation: "size service TokenUser information",
            win32_error: 122,
        });
    }
    if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
        return Err(last_error("GetTokenInformation(TokenUser size)"));
    }
    let mut buffer = vec![0u64; (required as usize).div_ceil(size_of::<u64>())];
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            required,
            &mut required,
        )
    } == 0
    {
        return Err(last_error("GetTokenInformation(TokenUser)"));
    }
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    if user.User.Sid.is_null() || unsafe { IsValidSid(user.User.Sid) } == 0 {
        return Err(WindowStationError {
            operation: "validate service user SID",
            win32_error: 87,
        });
    }
    let sid_length = unsafe { GetLengthSid(user.User.Sid) } as usize;
    if sid_length == 0 || sid_length > 68 {
        return Err(WindowStationError {
            operation: "measure service user SID",
            win32_error: 87,
        });
    }
    let sid = unsafe { std::slice::from_raw_parts(user.User.Sid.cast::<u8>(), sid_length) };
    Ok(sid.to_vec())
}

fn unique_desktop_name() -> String {
    let id = NEXT_OBJECT_ID.fetch_add(1, Ordering::Relaxed);
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let suffix = format!("{:x}-{:x}-{:x}", unsafe { GetCurrentProcessId() }, time, id);
    format!("OzmaDesktop-{suffix}")
}

fn nul_terminated(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

fn user_object_name(object: HANDLE) -> Result<String, WindowStationError> {
    let mut required = 0;
    let _ = unsafe { GetUserObjectInformationW(object, UOI_NAME, null_mut(), 0, &mut required) };
    if required < size_of::<u16>() as u32 || required > 64 * 1024 {
        return Err(WindowStationError {
            operation: "measure private user-object name",
            win32_error: 87,
        });
    }
    let mut name = vec![0u16; (required as usize).div_ceil(size_of::<u16>())];
    let mut written = 0;
    if unsafe {
        GetUserObjectInformationW(
            object,
            UOI_NAME,
            name.as_mut_ptr().cast(),
            (name.len() * size_of::<u16>()) as u32,
            &mut written,
        )
    } == 0
        || written < size_of::<u16>() as u32
    {
        return Err(last_error("GetUserObjectInformationW(private name)"));
    }
    let Some(terminator) = name.iter().position(|unit| *unit == 0) else {
        return Err(WindowStationError {
            operation: "terminate private user-object name",
            win32_error: 87,
        });
    };
    String::from_utf16(&name[..terminator]).map_err(|_| WindowStationError {
        operation: "decode private user-object name",
        win32_error: 1113,
    })
}

fn security_attributes(
    dacl: *mut ACL,
) -> Result<(Box<SECURITY_DESCRIPTOR>, SECURITY_ATTRIBUTES), WindowStationError> {
    let mut descriptor = Box::new(unsafe { zeroed::<SECURITY_DESCRIPTOR>() });
    if unsafe {
        InitializeSecurityDescriptor((&mut *descriptor as *mut SECURITY_DESCRIPTOR).cast(), 1)
    } == 0
    {
        return Err(last_error("InitializeSecurityDescriptor"));
    }
    if unsafe {
        SetSecurityDescriptorDacl(
            (&mut *descriptor as *mut SECURITY_DESCRIPTOR).cast(),
            1,
            dacl,
            0,
        )
    } == 0
    {
        return Err(last_error("SetSecurityDescriptorDacl"));
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: (&mut *descriptor as *mut SECURITY_DESCRIPTOR).cast(),
        bInheritHandle: 0,
    };
    Ok((descriptor, attributes))
}

#[link(name = "user32")]
unsafe extern "system" {
    fn CreateDesktopW(
        name: *const u16,
        device: *const u16,
        devmode: *const std::ffi::c_void,
        flags: u32,
        desired_access: u32,
        attributes: *const SECURITY_ATTRIBUTES,
    ) -> HDESK;
}

unsafe fn create_desktop(
    name: *const u16,
    desired_access: u32,
    attributes: *const SECURITY_ATTRIBUTES,
) -> HDESK {
    // Call through a local declaration so this experiment module does not add
    // the unrelated Graphics_Gdi feature merely to name DEVMODEW.
    unsafe { CreateDesktopW(name, null(), null(), 0, desired_access, attributes) }
}
