//! Linux/macOS Unix-domain transport provider for the C ABI.
//!
//! The kernel supplies this process's Unix peer credentials to the server.
//! This client sends no app identity or authorization claim; the server must
//! authenticate the peer and bind it to current policy.

use crate::{
    OzmaProviderV1, OzmaStatus, ProviderExchange, ProviderRelease, ABI_VERSION, MAX_JSON_BYTES,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::ptr;
use std::time::{Duration, Instant};

const PROTOCOL_VERSION: u16 = 1;
const MAX_FRAME_BYTES: usize = 64 * 1024;
const MAX_TIMEOUT_MS: u32 = 30_000;

struct Context {
    path: PathBuf,
    timeout: Duration,
}

pub struct OzmaUnixProvider {
    // The descriptor's `user_data` points into this stable Box allocation.
    _context: Box<Context>,
    descriptor: OzmaProviderV1,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Operation {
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
    OzmaFsHttpOpen,
    OzmaFsHttpSearch,
    OzmaFsEntryLookup,
    OzmaFsEntryFeed,
    OzmaFsEntrySnapshot,
    OzmaLogAppendSequenced,
    OzmaLogHead,
    OzmaFsEntryCreate,
    OzmaFsEntryMove,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct Request<'a> {
    protocol_version: u16,
    request_id: String,
    operation: Operation,
    payload: &'a Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    protocol_version: u16,
    request_id: String,
    result: Result<Value, BrokerFault>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum BrokerFault {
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

#[no_mangle]
/// Create a Unix-socket provider. `socket_path` must name a UTF-8
/// absolute path and timeout must be between 1 and 30,000 milliseconds.
///
/// # Safety
/// `socket_path` must reference `socket_path_len` readable bytes and
/// `out_provider` must reference writable pointer storage.
pub unsafe extern "C" fn ozma_unix_provider_create(
    socket_path: *const u8,
    socket_path_len: usize,
    timeout_ms: u32,
    out_provider: *mut *mut OzmaUnixProvider,
) -> OzmaStatus {
    if out_provider.is_null() {
        return OzmaStatus::InvalidArgument;
    }
    // SAFETY: caller guarantees writable output storage.
    unsafe { *out_provider = ptr::null_mut() };
    if socket_path.is_null() || socket_path_len == 0 || !(1..=MAX_TIMEOUT_MS).contains(&timeout_ms)
    {
        return OzmaStatus::InvalidArgument;
    }
    // SAFETY: caller promises the path bytes are readable for the given length.
    let bytes = unsafe { std::slice::from_raw_parts(socket_path, socket_path_len) };
    let Ok(path) = std::str::from_utf8(bytes) else {
        return OzmaStatus::InvalidArgument;
    };
    if !path.starts_with('/')
        || path.as_bytes().contains(&0)
        || path.len()
            >= std::mem::size_of::<libc::sockaddr_un>() - std::mem::size_of::<libc::sa_family_t>()
    {
        return OzmaStatus::InvalidArgument;
    }
    let mut context = Box::new(Context {
        path: PathBuf::from(path),
        timeout: Duration::from_millis(timeout_ms as u64),
    });
    let user_data = (&mut *context as *mut Context).cast::<c_void>();
    let descriptor = OzmaProviderV1 {
        abi_version: ABI_VERSION,
        struct_size: std::mem::size_of::<OzmaProviderV1>() as u32,
        user_data,
        exchange: Some(unix_exchange as ProviderExchange),
        release: Some(unix_release as ProviderRelease),
    };
    let provider = Box::new(OzmaUnixProvider {
        _context: context,
        descriptor,
    });
    // SAFETY: output slot validated above; handle owns its callback context.
    unsafe { *out_provider = Box::into_raw(provider) };
    OzmaStatus::Ok
}

#[no_mangle]
/// Borrow the provider descriptor for `ozma_client_create`. Keep its owner
/// alive until all clients created from the descriptor have been destroyed.
///
/// # Safety
/// `provider` must be null or a live provider handle from this module.
pub unsafe extern "C" fn ozma_unix_provider_descriptor(
    provider: *const OzmaUnixProvider,
) -> *const OzmaProviderV1 {
    if provider.is_null() {
        return ptr::null();
    }
    // SAFETY: caller promises a live provider handle.
    unsafe { &(*provider).descriptor }
}

#[no_mangle]
/// Destroy a provider handle after all clients using its descriptor are gone.
///
/// # Safety
/// `provider` must be null or a live unique handle from this module.
pub unsafe extern "C" fn ozma_unix_provider_destroy(provider: *mut OzmaUnixProvider) {
    if !provider.is_null() {
        // SAFETY: caller promises a unique live handle.
        unsafe { drop(Box::from_raw(provider)) };
    }
}

unsafe extern "C" fn unix_exchange(
    user_data: *mut c_void,
    operation: u32,
    request_json: *const u8,
    request_len: usize,
    response_json: *mut *mut u8,
    response_len: *mut usize,
) -> i32 {
    if response_json.is_null() || response_len.is_null() {
        return OzmaStatus::InvalidArgument as i32;
    }
    // SAFETY: callback contract provides writable output slots.
    unsafe {
        *response_json = ptr::null_mut();
        *response_len = 0;
    }
    if user_data.is_null()
        || request_json.is_null()
        || request_len == 0
        || request_len > MAX_JSON_BYTES
    {
        return OzmaStatus::InvalidArgument as i32;
    }
    // SAFETY: C ABI client provides a valid request allocation for this call.
    let payload_bytes = unsafe { std::slice::from_raw_parts(request_json, request_len) };
    let Ok(payload) = crate::parse_strict_json(payload_bytes) else {
        return OzmaStatus::InvalidJson as i32;
    };
    let Some(operation) = operation_from_code(operation) else {
        return OzmaStatus::UnsupportedOperation as i32;
    };
    // SAFETY: provider handle owns this Context until the client is destroyed.
    let context = unsafe { &*user_data.cast::<Context>() };
    // Stable content IDs let an exact retry replay the broker's receipt after
    // a lost reply. Domain-level callers should vary their request payload or
    // expected revision when beginning a distinct mutation.
    let request_id = match stable_request_id(operation, &payload) {
        Ok(id) => id,
        Err(_) => return OzmaStatus::InvalidJson as i32,
    };
    let request = Request {
        protocol_version: PROTOCOL_VERSION,
        request_id: request_id.clone(),
        operation,
        payload: &payload,
    };
    let Ok(encoded) = serde_json::to_vec(&request) else {
        return OzmaStatus::InvalidJson as i32;
    };
    if encoded.is_empty() || encoded.len() > MAX_FRAME_BYTES {
        return OzmaStatus::MessageTooLarge as i32;
    }
    match exchange(context, &encoded, &request_id) {
        Ok(value) => {
            let Ok(bytes) = serde_json::to_vec(&value) else {
                return OzmaStatus::ProviderError as i32;
            };
            if bytes.len() > MAX_JSON_BYTES {
                return OzmaStatus::MessageTooLarge as i32;
            }
            let allocation = unsafe { libc::malloc(bytes.len()).cast::<u8>() };
            if allocation.is_null() {
                return OzmaStatus::OutOfMemory as i32;
            }
            // SAFETY: malloc returned bytes.len() writable bytes; output slots checked.
            unsafe {
                ptr::copy_nonoverlapping(bytes.as_ptr(), allocation, bytes.len());
                *response_json = allocation;
                *response_len = bytes.len();
            }
            OzmaStatus::Ok as i32
        }
        Err(status) => status as i32,
    }
}

unsafe extern "C" fn unix_release(_: *mut c_void, response: *mut u8, _: usize) {
    if !response.is_null() {
        unsafe { libc::free(response.cast()) }
    }
}

fn exchange(context: &Context, encoded: &[u8], request_id: &str) -> Result<Value, OzmaStatus> {
    let deadline = Instant::now()
        .checked_add(context.timeout)
        .ok_or(OzmaStatus::InvalidArgument)?;
    let mut stream = connect_until(&context.path, deadline).map_err(map_io)?;
    let length = u32::try_from(encoded.len()).map_err(|_| OzmaStatus::MessageTooLarge)?;
    write_all_until(&mut stream, &length.to_be_bytes(), deadline).map_err(map_io)?;
    write_all_until(&mut stream, encoded, deadline).map_err(map_io)?;
    let mut prefix = [0u8; 4];
    read_exact_until(&mut stream, &mut prefix, deadline).map_err(map_io)?;
    let response_len = u32::from_be_bytes(prefix) as usize;
    if response_len == 0 || response_len > MAX_FRAME_BYTES {
        return Err(OzmaStatus::ProviderError);
    }
    let mut bytes = vec![0; response_len];
    read_exact_until(&mut stream, &mut bytes, deadline).map_err(map_io)?;
    let value = crate::parse_strict_json(&bytes).map_err(|_| OzmaStatus::InvalidJson)?;
    let response: Response = serde_json::from_value(value).map_err(|_| OzmaStatus::InvalidJson)?;
    if response.protocol_version != PROTOCOL_VERSION || response.request_id != request_id {
        return Err(OzmaStatus::ProviderError);
    }
    response.result.map_err(map_fault)
}

fn connect_until(path: &std::path::Path, deadline: Instant) -> io::Result<UnixStream> {
    loop {
        match connect_once(path, deadline) {
            Ok(stream) => return Ok(stream),
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::ENOENT) | Some(libc::ECONNREFUSED)
                ) =>
            {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "unix provider connection deadline exceeded",
                    ));
                }
                std::thread::sleep(remaining.min(Duration::from_millis(10)));
            }
            Err(error) => return Err(error),
        }
    }
}

fn connect_once(path: &std::path::Path, deadline: Instant) -> io::Result<UnixStream> {
    use std::os::fd::IntoRawFd;
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is freshly created and owned here.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    if unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0
        || unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: zero is a valid initial state for sockaddr_un.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    if bytes.len() >= address.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket path too long",
        ));
    }
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes.iter().copied()) {
        *slot = byte as libc::c_char;
    }
    let length =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;
    #[cfg(target_os = "macos")]
    {
        address.sun_len = length as u8;
    }
    let rc = unsafe {
        libc::connect(
            owned.as_raw_fd(),
            (&address as *const libc::sockaddr_un).cast(),
            length,
        )
    };
    if rc != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(error);
        }
        poll_until(owned.as_raw_fd(), libc::POLLOUT, deadline)?;
        let mut socket_error = 0i32;
        let mut error_len = std::mem::size_of::<i32>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                owned.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut socket_error as *mut i32).cast(),
                &mut error_len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        if socket_error != 0 {
            return Err(io::Error::from_raw_os_error(socket_error));
        }
    }
    let raw = owned.into_raw_fd();
    // SAFETY: ownership of the live socket fd was transferred from OwnedFd.
    let stream = unsafe { UnixStream::from_raw_fd(raw) };
    stream.set_nonblocking(true)?;
    Ok(stream)
}

fn poll_until(fd: std::os::fd::RawFd, events: i16, deadline: Instant) -> io::Result<()> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "unix provider deadline exceeded",
            ));
        }
        let millis = remaining
            .as_millis()
            .saturating_add(1)
            .min(i32::MAX as u128) as i32;
        let mut descriptor = libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut descriptor, 1, millis) };
        if result > 0 {
            return Ok(());
        }
        if result == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "unix provider deadline exceeded",
            ));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn read_exact_until(
    stream: &mut UnixStream,
    bytes: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    let mut offset = 0;
    while offset < bytes.len() {
        match stream.read(&mut bytes[offset..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => offset += n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                poll_until(stream.as_raw_fd(), libc::POLLIN, deadline)?
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
fn write_all_until(stream: &mut UnixStream, bytes: &[u8], deadline: Instant) -> io::Result<()> {
    let mut offset = 0;
    while offset < bytes.len() {
        match stream.write(&bytes[offset..]) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => offset += n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                poll_until(stream.as_raw_fd(), libc::POLLOUT, deadline)?
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
fn operation_from_code(code: u32) -> Option<Operation> {
    match code {
        1 => Some(Operation::Health),
        2 => Some(Operation::WorkloadSubmit),
        3 => Some(Operation::WorkloadGet),
        4 => Some(Operation::WorkloadStop),
        5 => Some(Operation::SettingsGet),
        6 => Some(Operation::SettingsPut),
        7 => Some(Operation::OzmaFsGet),
        8 => Some(Operation::OzmaFsPut),
        9 => Some(Operation::OzmaFsOpen),
        10 => Some(Operation::OzmaFsRead),
        11 => Some(Operation::OzmaFsRenew),
        12 => Some(Operation::OzmaFsRelease),
        13 => Some(Operation::OzmaFsSnapshot),
        14 => Some(Operation::OzmaFsCommittedFeed),
        15 => Some(Operation::OzmaFsIndexQuery),
        16 => Some(Operation::OzmaFsObserve),
        17 => Some(Operation::OzmaFsWarm),
        18 => Some(Operation::OzmaFsResidencyRead),
        19 => Some(Operation::OzmaFsResidencyRelease),
        20 => Some(Operation::OzmaLogAppend),
        21 => Some(Operation::OzmaLogTail),
        22 => Some(Operation::OzmaLogExport),
        23 => Some(Operation::OzmaFsSessionOpen),
        24 => Some(Operation::OzmaFsSessionJoin),
        25 => Some(Operation::OzmaFsSessionPropose),
        26 => Some(Operation::OzmaFsSessionObserve),
        27 => Some(Operation::OzmaFsSessionRevoke),
        28 => Some(Operation::OzmaFsSessionClose),
        29 => Some(Operation::OzmaFsSessionObservePayloads),
        30 => Some(Operation::StatusRead),
        31 => Some(Operation::MappingBootstrap),
        32 => Some(Operation::OzmaFsResidencyRenew),
        33 => Some(Operation::OzmaFsHttpOpen),
        34 => Some(Operation::OzmaFsHttpSearch),
        35 => Some(Operation::OzmaFsEntryLookup),
        36 => Some(Operation::OzmaFsEntryFeed),
        37 => Some(Operation::OzmaFsEntrySnapshot),
        44 => Some(Operation::OzmaLogAppendSequenced),
        45 => Some(Operation::OzmaLogHead),
        46 => Some(Operation::OzmaFsEntryCreate),
        47 => Some(Operation::OzmaFsEntryMove),
        _ => None,
    }
}
fn map_fault(fault: BrokerFault) -> OzmaStatus {
    match fault {
        BrokerFault::Denied => OzmaStatus::Denied,
        BrokerFault::Unavailable => OzmaStatus::Unavailable,
        BrokerFault::BackendUnavailable => OzmaStatus::Unavailable,
        BrokerFault::Uncertain => OzmaStatus::Uncertain,
        BrokerFault::InvalidRequest => OzmaStatus::InvalidArgument,
        BrokerFault::Unsupported => OzmaStatus::UnsupportedOperation,
        BrokerFault::Conflict => OzmaStatus::Conflict,
        BrokerFault::NotFound => OzmaStatus::NotFound,
        BrokerFault::ResourceExhausted => OzmaStatus::ResourceExhausted,
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn stable_request_id(operation: Operation, payload: &Value) -> Result<String, serde_json::Error> {
    let canonical = serde_json::to_vec(&(operation, payload))?;
    Ok(hex(&Sha256::digest(canonical)))
}
fn map_io(error: io::Error) -> OzmaStatus {
    match error.kind() {
        io::ErrorKind::TimedOut => OzmaStatus::Unavailable,
        io::ErrorKind::InvalidInput => OzmaStatus::InvalidArgument,
        _ => OzmaStatus::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ozma_client_create, ozma_client_destroy, ozma_client_exchange_json};
    use serde_json::{json, Value};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn item_store_operation_codes_are_stable_and_use_wire_names() {
        assert!(matches!(operation_from_code(7), Some(Operation::OzmaFsGet)));
        assert!(matches!(operation_from_code(8), Some(Operation::OzmaFsPut)));
        assert!(matches!(
            operation_from_code(9),
            Some(Operation::OzmaFsOpen)
        ));
        assert!(matches!(
            operation_from_code(10),
            Some(Operation::OzmaFsRead)
        ));
        assert!(matches!(
            operation_from_code(11),
            Some(Operation::OzmaFsRenew)
        ));
        assert!(matches!(
            operation_from_code(12),
            Some(Operation::OzmaFsRelease)
        ));
        assert!(matches!(
            operation_from_code(13),
            Some(Operation::OzmaFsSnapshot)
        ));
        assert!(matches!(
            operation_from_code(14),
            Some(Operation::OzmaFsCommittedFeed)
        ));
        assert!(matches!(
            operation_from_code(15),
            Some(Operation::OzmaFsIndexQuery)
        ));
        assert!(matches!(
            operation_from_code(16),
            Some(Operation::OzmaFsObserve)
        ));
        assert!(matches!(
            operation_from_code(17),
            Some(Operation::OzmaFsWarm)
        ));
        assert!(matches!(
            operation_from_code(18),
            Some(Operation::OzmaFsResidencyRead)
        ));
        assert!(matches!(
            operation_from_code(19),
            Some(Operation::OzmaFsResidencyRelease)
        ));
        assert!(matches!(
            operation_from_code(32),
            Some(Operation::OzmaFsResidencyRenew)
        ));
        assert!(matches!(
            operation_from_code(33),
            Some(Operation::OzmaFsHttpOpen)
        ));
        assert!(matches!(
            operation_from_code(34),
            Some(Operation::OzmaFsHttpSearch)
        ));
        assert!(matches!(
            operation_from_code(35),
            Some(Operation::OzmaFsEntryLookup)
        ));
        assert!(matches!(
            operation_from_code(36),
            Some(Operation::OzmaFsEntryFeed)
        ));
        assert!(matches!(
            operation_from_code(37),
            Some(Operation::OzmaFsEntrySnapshot)
        ));
        assert_eq!(
            serde_json::to_string(&operation_from_code(13).unwrap()).unwrap(),
            "\"ozma_fs_snapshot\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(14).unwrap()).unwrap(),
            "\"ozma_fs_committed_feed\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(15).unwrap()).unwrap(),
            "\"ozma_fs_index_query\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(16).unwrap()).unwrap(),
            "\"ozma_fs_observe\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(17).unwrap()).unwrap(),
            "\"ozma_fs_warm\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(18).unwrap()).unwrap(),
            "\"ozma_fs_residency_read\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(19).unwrap()).unwrap(),
            "\"ozma_fs_residency_release\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(33).unwrap()).unwrap(),
            "\"ozma_fs_http_open\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(34).unwrap()).unwrap(),
            "\"ozma_fs_http_search\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(35).unwrap()).unwrap(),
            "\"ozma_fs_entry_lookup\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(36).unwrap()).unwrap(),
            "\"ozma_fs_entry_feed\""
        );
        assert!(matches!(
            operation_from_code(20),
            Some(Operation::OzmaLogAppend)
        ));
        assert!(matches!(
            operation_from_code(21),
            Some(Operation::OzmaLogTail)
        ));
        assert!(matches!(
            operation_from_code(22),
            Some(Operation::OzmaLogExport)
        ));
        assert_eq!(
            serde_json::to_string(&operation_from_code(20).unwrap()).unwrap(),
            "\"ozma_log_append\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(21).unwrap()).unwrap(),
            "\"ozma_log_tail\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(22).unwrap()).unwrap(),
            "\"ozma_log_export\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(44).unwrap()).unwrap(),
            "\"ozma_log_append_sequenced\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(45).unwrap()).unwrap(),
            "\"ozma_log_head\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(46).unwrap()).unwrap(),
            "\"ozma_fs_entry_create\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(47).unwrap()).unwrap(),
            "\"ozma_fs_entry_move\""
        );
        let first = stable_request_id(
            Operation::OzmaLogAppendSequenced,
            &serde_json::json!({
                "stream":"events",
                "expected_previous_sequence":0,
                "payload":[1,2,3]
            }),
        )
        .unwrap();
        let next = stable_request_id(
            Operation::OzmaLogAppendSequenced,
            &serde_json::json!({
                "stream":"events",
                "expected_previous_sequence":1,
                "payload":[1,2,3]
            }),
        )
        .unwrap();
        assert_ne!(first, next);
        let create_payload = serde_json::json!({
            "item":"readme",
            "path":"/docs/readme.md",
            "replace":false
        });
        let create_id = stable_request_id(Operation::OzmaFsEntryCreate, &create_payload).unwrap();
        assert_eq!(
            create_id,
            stable_request_id(Operation::OzmaFsEntryCreate, &create_payload).unwrap()
        );
        assert_ne!(
            create_id,
            stable_request_id(
                Operation::OzmaFsEntryCreate,
                &serde_json::json!({
                    "item":"readme",
                    "path":"/docs/readme.md",
                    "replace":true
                })
            )
            .unwrap()
        );
        assert_ne!(
            create_id,
            stable_request_id(Operation::OzmaFsEntryMove, &create_payload).unwrap()
        );
        assert!(matches!(
            operation_from_code(23),
            Some(Operation::OzmaFsSessionOpen)
        ));
        assert!(matches!(
            operation_from_code(24),
            Some(Operation::OzmaFsSessionJoin)
        ));
        assert!(matches!(
            operation_from_code(25),
            Some(Operation::OzmaFsSessionPropose)
        ));
        assert!(matches!(
            operation_from_code(26),
            Some(Operation::OzmaFsSessionObserve)
        ));
        assert!(matches!(
            operation_from_code(27),
            Some(Operation::OzmaFsSessionRevoke)
        ));
        assert!(matches!(
            operation_from_code(28),
            Some(Operation::OzmaFsSessionClose)
        ));
        assert_eq!(
            serde_json::to_string(&operation_from_code(23).unwrap()).unwrap(),
            "\"ozma_fs_session_open\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(24).unwrap()).unwrap(),
            "\"ozma_fs_session_join\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(25).unwrap()).unwrap(),
            "\"ozma_fs_session_propose\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(26).unwrap()).unwrap(),
            "\"ozma_fs_session_observe\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(27).unwrap()).unwrap(),
            "\"ozma_fs_session_revoke\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(28).unwrap()).unwrap(),
            "\"ozma_fs_session_close\""
        );
        assert!(matches!(
            operation_from_code(29),
            Some(Operation::OzmaFsSessionObservePayloads)
        ));
        assert_eq!(
            serde_json::to_string(&operation_from_code(29).unwrap()).unwrap(),
            "\"ozma_fs_session_observe_payloads\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(30).unwrap()).unwrap(),
            "\"status_read\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(31).unwrap()).unwrap(),
            "\"mapping_bootstrap\""
        );
        assert_eq!(
            serde_json::to_string(&operation_from_code(32).unwrap()).unwrap(),
            "\"ozma_fs_residency_renew\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::OzmaFsGet).unwrap(),
            "\"ozma_fs_get\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::OzmaFsOpen).unwrap(),
            "\"ozma_fs_open\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::OzmaFsPut).unwrap(),
            "\"ozma_fs_put\""
        );
    }

    fn temp_socket(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        // Keep the socket path short enough for Darwin's smaller SUN_LEN
        // bound. The default macOS temp directory includes a long per-user
        // path, so putting another descriptive directory beneath it can make
        // otherwise-valid test sockets fail before the provider is created.
        let dir = std::path::PathBuf::from("/tmp").join(format!(
            "o{}-{}-{name}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        (dir.join("broker.sock"), dir)
    }
    fn create(path: &std::path::Path, timeout: u32) -> *mut OzmaUnixProvider {
        let path = path.as_os_str().as_encoded_bytes();
        let mut handle = ptr::null_mut();
        // SAFETY: path bytes and output slot are valid for this call.
        assert_eq!(
            unsafe { ozma_unix_provider_create(path.as_ptr(), path.len(), timeout, &mut handle) },
            OzmaStatus::Ok
        );
        handle
    }
    fn client(provider: *mut OzmaUnixProvider) -> *mut crate::OzmaClient {
        // SAFETY: provider handle remains live while this client exists.
        let descriptor = unsafe { ozma_unix_provider_descriptor(provider) };
        let mut client = ptr::null_mut();
        // SAFETY: descriptor belongs to live provider; output slot is valid.
        assert_eq!(
            unsafe { ozma_client_create(descriptor, &mut client) },
            OzmaStatus::Ok
        );
        client
    }
    fn read_frame(stream: &mut std::os::unix::net::UnixStream) -> Value {
        let mut prefix = [0; 4];
        stream.read_exact(&mut prefix).unwrap();
        let len = u32::from_be_bytes(prefix) as usize;
        assert!((1..=MAX_FRAME_BYTES).contains(&len));
        let mut body = vec![0; len];
        stream.read_exact(&mut body).unwrap();
        serde_json::from_slice(&body).unwrap()
    }
    fn respond(stream: &mut std::os::unix::net::UnixStream, request: &Value, result: Value) {
        let response =
            json!({"protocol_version":1,"request_id":request["request_id"],"result":result});
        let bytes = serde_json::to_vec(&response).unwrap();
        stream
            .write_all(&(bytes.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&bytes).unwrap();
    }

    #[test]
    fn framed_local_exchange_round_trips_and_matches_request_id() {
        let (path, dir) = temp_socket("roundtrip");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_frame(&mut stream);
            assert_eq!(request["protocol_version"], 1);
            assert_eq!(request["operation"], "settings_get");
            let id = request["request_id"].as_str().unwrap();
            assert_eq!(id.len(), 64);
            assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
            respond(&mut stream, &request, json!({"Ok":{"value":"dark"}}));
        });
        let provider = create(&path, 500);
        let client = client(provider);
        let body = br#"{"key":"theme"}"#;
        let mut output = ptr::null_mut();
        // SAFETY: live client, readable request, and writable output slot.
        assert_eq!(
            unsafe { ozma_client_exchange_json(client, 5, body.as_ptr(), body.len(), &mut output) },
            OzmaStatus::Ok
        );
        // SAFETY: output was produced by successful exchange.
        let response = unsafe {
            std::slice::from_raw_parts(
                crate::ozma_buffer_data(output),
                crate::ozma_buffer_len(output),
            )
        };
        assert_eq!(
            serde_json::from_slice::<Value>(response).unwrap(),
            json!({"value":"dark"})
        );
        unsafe {
            crate::ozma_buffer_destroy(output);
            ozma_client_destroy(client);
            ozma_unix_provider_destroy(provider);
        }
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn unix_sequenced_log_routes_include_sequence_in_id_and_replay_exact_retry() {
        let (path, dir) = temp_socket("sequenced-log");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let sequenced_payload = json!({
                "stream":"events",
                "expected_previous_sequence":7,
                "payload":[1,2,3]
            });
            let (mut lost, _) = listener.accept().unwrap();
            let first = read_frame(&mut lost);
            assert_eq!(first["operation"], "ozma_log_append_sequenced");
            assert_eq!(first["payload"], sequenced_payload);
            let first_id = first["request_id"].as_str().unwrap().to_owned();
            assert_eq!(
                first_id,
                stable_request_id(Operation::OzmaLogAppendSequenced, &sequenced_payload).unwrap()
            );
            drop(lost); // ambiguous/lost reply after the request was received

            let (mut retry, _) = listener.accept().unwrap();
            let replay = read_frame(&mut retry);
            assert_eq!(replay["operation"], "ozma_log_append_sequenced");
            assert_eq!(replay["payload"], sequenced_payload);
            assert_eq!(replay["request_id"], first_id);
            respond(
                &mut retry,
                &replay,
                json!({"Ok":{"sequence":8,"digest":"event","replayed":true}}),
            );

            let (mut head, _) = listener.accept().unwrap();
            let request = read_frame(&mut head);
            let head_payload = json!({"stream":"events"});
            assert_eq!(request["operation"], "ozma_log_head");
            assert_eq!(request["payload"], head_payload);
            assert_eq!(
                request["request_id"],
                stable_request_id(Operation::OzmaLogHead, &head_payload).unwrap()
            );
            respond(&mut head, &request, json!({"Ok":{"latest_sequence":8}}));
        });

        let provider = create(&path, 500);
        let client = client(provider);
        let append = br#"{"stream":"events","expected_previous_sequence":7,"payload":[1,2,3]}"#;
        let mut output = ptr::null_mut();
        assert_eq!(
            unsafe {
                ozma_client_exchange_json(client, 44, append.as_ptr(), append.len(), &mut output)
            },
            OzmaStatus::Unavailable
        );
        assert!(output.is_null());

        assert_eq!(
            unsafe {
                ozma_client_exchange_json(client, 44, append.as_ptr(), append.len(), &mut output)
            },
            OzmaStatus::Ok
        );
        let response = unsafe {
            std::slice::from_raw_parts(
                crate::ozma_buffer_data(output),
                crate::ozma_buffer_len(output),
            )
        };
        assert_eq!(
            serde_json::from_slice::<Value>(response).unwrap(),
            json!({"sequence":8,"digest":"event","replayed":true})
        );
        unsafe { crate::ozma_buffer_destroy(output) };

        let head_payload = br#"{"stream":"events"}"#;
        assert_eq!(
            unsafe {
                ozma_client_exchange_json(
                    client,
                    45,
                    head_payload.as_ptr(),
                    head_payload.len(),
                    &mut output,
                )
            },
            OzmaStatus::Ok
        );
        let response = unsafe {
            std::slice::from_raw_parts(
                crate::ozma_buffer_data(output),
                crate::ozma_buffer_len(output),
            )
        };
        assert_eq!(
            serde_json::from_slice::<Value>(response).unwrap(),
            json!({"latest_sequence":8})
        );
        unsafe {
            crate::ozma_buffer_destroy(output);
            ozma_client_destroy(client);
            ozma_unix_provider_destroy(provider);
        }
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn stalled_server_returns_unavailable_within_absolute_io_deadline() {
        let (path, dir) = temp_socket("deadline");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_frame(&mut stream);
            std::thread::sleep(Duration::from_millis(150));
        });
        let provider = create(&path, 30);
        let client = client(provider);
        let body = br#"{"key":"theme"}"#;
        let mut output = ptr::null_mut();
        let start = Instant::now();
        // SAFETY: live client, readable request, and writable output slot.
        assert_eq!(
            unsafe { ozma_client_exchange_json(client, 5, body.as_ptr(), body.len(), &mut output) },
            OzmaStatus::Unavailable
        );
        assert!(output.is_null());
        assert!(start.elapsed() < Duration::from_millis(120));
        unsafe {
            ozma_client_destroy(client);
            ozma_unix_provider_destroy(provider);
        }
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn connection_retries_until_socket_appears_within_deadline() {
        let (path, dir) = temp_socket("late-listener");
        let server_path = path.clone();
        let server = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            let listener = UnixListener::bind(server_path).unwrap();
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_frame(&mut stream);
            respond(&mut stream, &request, json!({"Ok":{"value":"dark"}}));
        });
        let provider = create(&path, 500);
        let client = client(provider);
        let body = br#"{"key":"theme"}"#;
        let mut output = ptr::null_mut();
        // SAFETY: live client, readable request, and writable output slot.
        assert_eq!(
            unsafe { ozma_client_exchange_json(client, 5, body.as_ptr(), body.len(), &mut output) },
            OzmaStatus::Ok
        );
        assert!(!output.is_null());
        unsafe {
            crate::ozma_buffer_destroy(output);
            ozma_client_destroy(client);
            ozma_unix_provider_destroy(provider);
        }
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn broker_fault_statuses_remain_typed() {
        let (path, dir) = temp_socket("fault");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_frame(&mut stream);
            respond(&mut stream, &request, json!({"Err":"conflict"}));
        });
        let provider = create(&path, 500);
        let client = client(provider);
        let body = br#"{"key":"theme"}"#;
        let mut output = ptr::null_mut();
        // SAFETY: live client, readable request, and writable output slot.
        assert_eq!(
            unsafe { ozma_client_exchange_json(client, 5, body.as_ptr(), body.len(), &mut output) },
            OzmaStatus::Conflict
        );
        assert!(output.is_null());
        unsafe {
            ozma_client_destroy(client);
            ozma_unix_provider_destroy(provider);
        }
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn unix_socket_rejects_duplicate_key_response_without_output_buffer() {
        let (path, dir) = temp_socket("duplicate-response-key");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_frame(&mut stream);
            let request_id = request["request_id"].as_str().unwrap();
            let response = format!(
                "{{\"protocol_version\":1,\"request_id\":\"{request_id}\",\"request_id\":\"{request_id}\",\"result\":{{\"Ok\":{{\"value\":\"dark\"}}}}}}"
            );
            stream
                .write_all(&(response.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(response.as_bytes()).unwrap();
        });
        let provider = create(&path, 500);
        let client = client(provider);
        let body = br#"{"key":"theme"}"#;
        let mut output = ptr::null_mut();
        // SAFETY: live client, readable request, and writable output slot.
        assert_eq!(
            unsafe { ozma_client_exchange_json(client, 5, body.as_ptr(), body.len(), &mut output) },
            OzmaStatus::InvalidJson
        );
        assert!(output.is_null());
        unsafe {
            ozma_client_destroy(client);
            ozma_unix_provider_destroy(provider);
        }
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn settings_get_namespace_override_fault_maps_to_invalid_argument() {
        let (path, dir) = temp_socket("namespace-override");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_frame(&mut stream);
            assert_eq!(request["operation"], "settings_get");
            assert_eq!(request["payload"]["namespace"], "forged.namespace");
            respond(&mut stream, &request, json!({"Err":"invalid_request"}));
        });
        let provider = create(&path, 500);
        let client = client(provider);
        let body = br#"{"key":"shared-key","namespace":"forged.namespace"}"#;
        let mut output = ptr::null_mut();
        // SAFETY: live client, readable request, and writable output slot.
        assert_eq!(
            unsafe { ozma_client_exchange_json(client, 5, body.as_ptr(), body.len(), &mut output) },
            OzmaStatus::InvalidArgument
        );
        assert!(output.is_null());
        unsafe {
            ozma_client_destroy(client);
            ozma_unix_provider_destroy(provider);
        }
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn socket_provider_validates_path_and_timeout() {
        let mut handle = ptr::null_mut();
        let path = b"relative.sock";
        // SAFETY: input and output buffers are valid; validation must reject path.
        assert_eq!(
            unsafe { ozma_unix_provider_create(path.as_ptr(), path.len(), 100, &mut handle) },
            OzmaStatus::InvalidArgument
        );
        let path = b"/tmp/broker.sock";
        // SAFETY: input and output buffers are valid; validation must reject timeout.
        assert_eq!(
            unsafe { ozma_unix_provider_create(path.as_ptr(), path.len(), 0, &mut handle) },
            OzmaStatus::InvalidArgument
        );
    }

    #[test]
    fn identical_retry_has_stable_request_id_and_changed_body_does_not() {
        let payload = json!({"key":"theme","expected_revision":4});
        assert_eq!(
            stable_request_id(Operation::SettingsPut, &payload).unwrap(),
            stable_request_id(Operation::SettingsPut, &payload).unwrap()
        );
        assert_ne!(
            stable_request_id(Operation::SettingsPut, &payload).unwrap(),
            stable_request_id(Operation::SettingsGet, &payload).unwrap()
        );
        assert_ne!(
            stable_request_id(Operation::SettingsPut, &payload).unwrap(),
            stable_request_id(
                Operation::SettingsPut,
                &json!({"key":"theme","expected_revision":5})
            )
            .unwrap()
        );
    }
}
