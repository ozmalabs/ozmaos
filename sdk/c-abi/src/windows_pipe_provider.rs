//! Windows Named Pipe provider for the portable C ABI.
//!
//! The pipe server receives the real connecting process token through normal
//! Windows pipe security/impersonation APIs. This client never sends an app ID;
//! the server must authenticate the process and bind any app session itself.

use crate::{
    named_pipe_protocol, OzmaProviderV1, OzmaStatus, ProviderExchange, ProviderRelease,
    ABI_VERSION, MAX_JSON_BYTES,
};
use std::ffi::c_void;
use std::ptr;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_PIPE_BUSY,
    GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
};
use windows_sys::Win32::System::Pipes::{
    SetNamedPipeHandleState, WaitNamedPipeW, PIPE_READMODE_BYTE,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

const MAX_TIMEOUT_MS: u32 = 30_000;
const MAX_PIPE_PATH_UNITS: usize = 32_767;

struct Context {
    path: Vec<u16>,
    timeout: Duration,
}
pub struct OzmaWindowsPipeProvider {
    _context: Box<Context>,
    descriptor: OzmaProviderV1,
}

#[no_mangle]
/// Create a provider for a named pipe such as `\\.\pipe\ozma-broker`.
/// `timeout_ms` bounds opening and all request/response I/O to 1..=30 seconds.
///
/// # Safety
/// Path bytes must be readable for the specified length and output must be writable.
pub unsafe extern "C" fn ozma_windows_pipe_provider_create(
    path: *const u8,
    path_len: usize,
    timeout_ms: u32,
    out: *mut *mut OzmaWindowsPipeProvider,
) -> OzmaStatus {
    if out.is_null() {
        return OzmaStatus::InvalidArgument;
    }
    unsafe {
        *out = ptr::null_mut();
    }
    if path.is_null() || path_len == 0 || !(1..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
        return OzmaStatus::InvalidArgument;
    }
    let bytes = unsafe { std::slice::from_raw_parts(path, path_len) };
    let Ok(path) = std::str::from_utf8(bytes) else {
        return OzmaStatus::InvalidArgument;
    };
    if !path.starts_with(r"\\.\pipe\") || path.contains('\0') {
        return OzmaStatus::InvalidArgument;
    }
    let mut wide: Vec<u16> = path.encode_utf16().collect();
    if wide.len() >= MAX_PIPE_PATH_UNITS {
        return OzmaStatus::InvalidArgument;
    }
    wide.push(0);
    let mut context = Box::new(Context {
        path: wide,
        timeout: Duration::from_millis(timeout_ms as u64),
    });
    let user_data = (&mut *context as *mut Context).cast::<c_void>();
    let descriptor = OzmaProviderV1 {
        abi_version: ABI_VERSION,
        struct_size: std::mem::size_of::<OzmaProviderV1>() as u32,
        user_data,
        exchange: Some(pipe_exchange as ProviderExchange),
        release: Some(pipe_release as ProviderRelease),
    };
    let provider = Box::new(OzmaWindowsPipeProvider {
        _context: context,
        descriptor,
    });
    unsafe { *out = Box::into_raw(provider) };
    OzmaStatus::Ok
}

#[no_mangle]
/// Borrow the descriptor until all C clients using it have been destroyed.
/// # Safety `provider` must be null or a live provider handle.
pub unsafe extern "C" fn ozma_windows_pipe_provider_descriptor(
    provider: *const OzmaWindowsPipeProvider,
) -> *const OzmaProviderV1 {
    if provider.is_null() {
        return ptr::null();
    }
    unsafe { &(*provider).descriptor }
}

#[no_mangle]
/// Destroy after all clients made from its descriptor have been destroyed.
/// # Safety `provider` must be null or a unique live handle.
pub unsafe extern "C" fn ozma_windows_pipe_provider_destroy(
    provider: *mut OzmaWindowsPipeProvider,
) {
    if !provider.is_null() {
        unsafe { drop(Box::from_raw(provider)) }
    }
}

unsafe extern "C" fn pipe_exchange(
    user: *mut c_void,
    operation: u32,
    request: *const u8,
    request_len: usize,
    response: *mut *mut u8,
    response_len: *mut usize,
) -> i32 {
    if response.is_null() || response_len.is_null() {
        return OzmaStatus::InvalidArgument as i32;
    }
    unsafe {
        *response = ptr::null_mut();
        *response_len = 0;
    }
    if user.is_null() || request.is_null() || request_len == 0 || request_len > MAX_JSON_BYTES {
        return OzmaStatus::InvalidArgument as i32;
    }
    let input = unsafe { std::slice::from_raw_parts(request, request_len) };
    let Ok(payload) = crate::parse_strict_json(input) else {
        return OzmaStatus::InvalidJson as i32;
    };
    let Some(operation) = named_pipe_protocol::Operation::from_code(operation) else {
        return OzmaStatus::UnsupportedOperation as i32;
    };
    let context = unsafe { &*user.cast::<Context>() };
    let deadline = match Instant::now().checked_add(context.timeout) {
        Some(value) => value,
        None => return OzmaStatus::InvalidArgument as i32,
    };
    let mut pipe = match Pipe::connect(&context.path, deadline) {
        Ok(value) => value,
        Err(error) => return map_io(error) as i32,
    };
    match named_pipe_protocol::exchange(&mut pipe, operation, &payload, deadline) {
        Ok(value) => {
            let Ok(bytes) = serde_json::to_vec(&value) else {
                return OzmaStatus::ProviderError as i32;
            };
            if bytes.len() > MAX_JSON_BYTES {
                return OzmaStatus::MessageTooLarge as i32;
            }
            let len = bytes.len();
            let buffer = Box::into_raw(bytes.into_boxed_slice()).cast::<u8>();
            unsafe {
                *response = buffer;
                *response_len = len;
            }
            OzmaStatus::Ok as i32
        }
        Err(status) => status as i32,
    }
}
unsafe extern "C" fn pipe_release(_: *mut c_void, response: *mut u8, len: usize) {
    if !response.is_null() {
        unsafe {
            drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
                response, len,
            )))
        }
    }
}

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

struct Pipe {
    handle: Handle,
}
impl Pipe {
    fn connect(path: &[u16], deadline: Instant) -> std::io::Result<Self> {
        loop {
            if deadline <= Instant::now() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "named pipe connect deadline",
                ));
            }
            let handle = unsafe {
                CreateFileW(
                    path.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    0 as HANDLE,
                )
            };
            if handle != INVALID_HANDLE_VALUE {
                let mut mode = PIPE_READMODE_BYTE;
                if unsafe { SetNamedPipeHandleState(handle, &mut mode, ptr::null(), ptr::null()) }
                    == 0
                {
                    let error = last_error();
                    unsafe { CloseHandle(handle) };
                    return Err(error);
                }
                return Ok(Self {
                    handle: Handle(handle),
                });
            }
            let code = unsafe { GetLastError() };
            if code != ERROR_PIPE_BUSY && code != ERROR_FILE_NOT_FOUND {
                return Err(std::io::Error::from_raw_os_error(code as i32));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let wait_ms = remaining
                .as_millis()
                .saturating_add(1)
                .min(u32::MAX as u128 - 1) as u32;
            let waited = unsafe { WaitNamedPipeW(path.as_ptr(), wait_ms) };
            if waited == 0 {
                let error = unsafe { GetLastError() };
                if error != ERROR_FILE_NOT_FOUND && error != ERROR_PIPE_BUSY {
                    return Err(std::io::Error::from_raw_os_error(error as i32));
                }
                std::thread::sleep(remaining.min(Duration::from_millis(5)));
            }
        }
    }

    fn io(
        &mut self,
        write: bool,
        buffer: *mut u8,
        len: usize,
        deadline: Instant,
    ) -> std::io::Result<usize> {
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event.is_null() {
            return Err(last_error());
        }
        let event = Handle(event);
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        overlapped.hEvent = event.0;
        let mut transferred = 0u32;
        let ok = unsafe {
            if write {
                windows_sys::Win32::Storage::FileSystem::WriteFile(
                    self.handle.0,
                    buffer,
                    len as u32,
                    ptr::null_mut(),
                    &mut overlapped,
                )
            } else {
                ReadFile(
                    self.handle.0,
                    buffer,
                    len as u32,
                    ptr::null_mut(),
                    &mut overlapped,
                )
            }
        };
        if ok == 0 && unsafe { GetLastError() } != ERROR_IO_PENDING {
            return Err(last_error());
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let wait_ms = remaining
            .as_millis()
            .saturating_add(1)
            .min(u32::MAX as u128 - 1) as u32;
        if unsafe { WaitForSingleObject(event.0, wait_ms) } == WAIT_TIMEOUT {
            unsafe {
                CancelIoEx(self.handle.0, &overlapped);
                WaitForSingleObject(event.0, u32::MAX);
            }
            let _ = unsafe { GetOverlappedResult(self.handle.0, &overlapped, &mut transferred, 0) };
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "named pipe I/O deadline",
            ));
        }
        if unsafe { GetOverlappedResult(self.handle.0, &overlapped, &mut transferred, 0) } == 0 {
            return Err(last_error());
        }
        if transferred == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        Ok(transferred as usize)
    }
}

impl named_pipe_protocol::PipeIo for Pipe {
    fn read_exact_until(&mut self, output: &mut [u8], deadline: Instant) -> std::io::Result<()> {
        let mut offset = 0;
        while offset < output.len() {
            offset += self.io(
                false,
                output[offset..].as_mut_ptr(),
                output.len() - offset,
                deadline,
            )?;
        }
        Ok(())
    }
    fn write_all_until(&mut self, input: &[u8], deadline: Instant) -> std::io::Result<()> {
        let mut offset = 0;
        while offset < input.len() {
            offset += self.io(
                true,
                input[offset..].as_ptr() as *mut u8,
                input.len() - offset,
                deadline,
            )?;
        }
        Ok(())
    }
}

fn last_error() -> std::io::Error {
    std::io::Error::from_raw_os_error(unsafe { GetLastError() } as i32)
}
fn map_io(error: std::io::Error) -> OzmaStatus {
    if error.kind() == std::io::ErrorKind::TimedOut {
        OzmaStatus::Unavailable
    } else {
        OzmaStatus::Unavailable
    }
}
