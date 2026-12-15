//! Versioned C transport shim for the OzmaOS SDK.
//!
//! This layer accepts an embedding host's transport callback. It carries no
//! identity, session, or capability minting API: the peer and trusted broker
//! remain responsible for authentication and authorization.

use serde::{de, Deserialize, Deserializer};
use serde_json::{Map, Number, Value};
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::slice;

pub const ABI_VERSION: u32 = 0x0001_0011;
const MAX_JSON_BYTES: usize = 1024 * 1024;
const MAX_LOG_STREAM_BYTES: usize = 128;
const MAX_LOG_RECORD_BYTES: usize = 8 * 1024;
const MAX_LOG_PAGE: u32 = 16;
const MAX_SESSION_IDENTIFIER_BYTES: usize = 256;
// JSON encodes every byte as a decimal number; keep the worst-case expanded
// request under the existing 64 KiB transport frame bound.
const MAX_SESSION_EDIT_BYTES: usize = 15 * 1024;
const MAX_SESSION_PAGE: u32 = 128;

#[cfg(any(
    target_os = "windows",
    all(test, any(target_os = "linux", target_os = "macos"))
))]
pub mod named_pipe_protocol;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod unix_provider;
#[cfg(target_os = "windows")]
pub mod windows_pipe_provider;

#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OzmaStatus {
    Ok = 0,
    InvalidArgument = 1,
    AbiMismatch = 2,
    UnsupportedOperation = 3,
    MessageTooLarge = 4,
    ProviderError = 5,
    Denied = 6,
    Unavailable = 7,
    InvalidJson = 8,
    OutOfMemory = 9,
    Internal = 10,
    Conflict = 11,
    NotFound = 12,
    ResourceExhausted = 13,
    Uncertain = 14,
}

pub type ProviderExchange = unsafe extern "C" fn(
    user_data: *mut c_void,
    operation: u32,
    request_json: *const u8,
    request_len: usize,
    response_json: *mut *mut u8,
    response_len: *mut usize,
) -> i32;

pub type ProviderRelease =
    unsafe extern "C" fn(user_data: *mut c_void, response_json: *mut u8, response_len: usize);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct OzmaProviderV1 {
    pub abi_version: u32,
    pub struct_size: u32,
    pub user_data: *mut c_void,
    pub exchange: Option<ProviderExchange>,
    pub release: Option<ProviderRelease>,
}

pub struct OzmaClient {
    provider: OzmaProviderV1,
}

pub struct OzmaBuffer {
    bytes: Vec<u8>,
}

/// One typed item in an OzmaFS residency warm request. `has_revision` must be
/// zero or one; when zero the current head revision is requested.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OzmaResidencyWarmItem {
    pub item: *const u8,
    pub item_len: usize,
    pub has_revision: u32,
    pub revision: u64,
}

/// Opaque collaboration token components returned by the broker's session-open
/// response. The application must preserve both components exactly.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OzmaCollaborationToken {
    pub id: *const u8,
    pub id_len: usize,
    pub incarnation: *const u8,
    pub incarnation_len: usize,
}

/// Owner-scoped operation 36 cursor. Preserve all three fields exactly.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OzmaFileEntryCursor {
    pub owner: *const u8,
    pub owner_len: usize,
    pub watermark: u64,
    pub after_sequence: u64,
}

/// Owner-scoped continuation for operation 37; all fields are copied exactly
/// into the request and must come from a prior snapshot response.
#[repr(C)]
pub struct OzmaFileEntrySnapshotCursor {
    pub owner: *const u8,
    pub owner_len: usize,
    pub entry_sequence: u64,
    pub content_sequence: u64,
    pub after_path: *const u8,
    pub after_path_len: usize,
}

unsafe fn residency_string<'a>(ptr: *const u8, len: usize) -> Result<&'a str, OzmaStatus> {
    if ptr.is_null() || len == 0 {
        return Err(OzmaStatus::InvalidArgument);
    }
    // SAFETY: each public caller documents the pointed-to range requirement.
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    std::str::from_utf8(bytes).map_err(|_| OzmaStatus::InvalidArgument)
}

unsafe fn residency_exchange(
    client: *mut OzmaClient,
    operation: u32,
    payload: Value,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    let Ok(bytes) = serde_json::to_vec(&payload) else {
        return OzmaStatus::Internal;
    };
    // SAFETY: payload storage stays live for the synchronous exchange.
    unsafe {
        ozma_client_exchange_json(client, operation, bytes.as_ptr(), bytes.len(), out_response)
    }
}

unsafe fn log_stream<'a>(ptr: *const u8, len: usize) -> Result<&'a str, OzmaStatus> {
    if ptr.is_null() || len == 0 || len > MAX_LOG_STREAM_BYTES {
        return Err(OzmaStatus::InvalidArgument);
    }
    // SAFETY: caller guarantees a readable UTF-8 byte range for this call.
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    if !bytes
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || b"._-:@".contains(byte))
    {
        return Err(OzmaStatus::InvalidArgument);
    }
    std::str::from_utf8(bytes).map_err(|_| OzmaStatus::InvalidArgument)
}

unsafe fn log_payload(ptr: *const u8, len: usize) -> Result<Vec<u8>, OzmaStatus> {
    if len > MAX_LOG_RECORD_BYTES {
        return Err(OzmaStatus::ResourceExhausted);
    }
    if len == 0 {
        return Ok(Vec::new());
    }
    if ptr.is_null() {
        return Err(OzmaStatus::InvalidArgument);
    }
    // SAFETY: caller guarantees a readable byte range for this call.
    Ok(unsafe { slice::from_raw_parts(ptr, len) }.to_vec())
}

unsafe fn log_exchange(
    client: *mut OzmaClient,
    operation: u32,
    payload: Value,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    if out_response.is_null() {
        return OzmaStatus::InvalidArgument;
    }
    unsafe { *out_response = ptr::null_mut() };
    if client.is_null() {
        return OzmaStatus::InvalidArgument;
    }
    let Ok(bytes) = serde_json::to_vec(&payload) else {
        return OzmaStatus::Internal;
    };
    // SAFETY: the encoded payload remains live for the synchronous exchange.
    unsafe {
        ozma_client_exchange_json(client, operation, bytes.as_ptr(), bytes.len(), out_response)
    }
}

unsafe fn collaboration_string<'a>(ptr: *const u8, len: usize) -> Result<&'a str, OzmaStatus> {
    if len == 0 || len > MAX_SESSION_IDENTIFIER_BYTES {
        return Err(OzmaStatus::InvalidArgument);
    }
    // SAFETY: forwarded from the public FFI function's range contract.
    unsafe { residency_string(ptr, len) }
}

unsafe fn collaboration_token(token: *const OzmaCollaborationToken) -> Result<Value, OzmaStatus> {
    if token.is_null() {
        return Err(OzmaStatus::InvalidArgument);
    }
    // SAFETY: caller supplies a readable token structure for this call.
    let token = unsafe { &*token };
    // SAFETY: token fields are caller-owned readable byte ranges.
    let id = unsafe { collaboration_string(token.id, token.id_len) }?;
    // SAFETY: token fields are caller-owned readable byte ranges.
    let incarnation = unsafe { collaboration_string(token.incarnation, token.incarnation_len) }?;
    Ok(serde_json::json!({"id": id, "incarnation": incarnation}))
}

unsafe fn typed_exchange(
    client: *mut OzmaClient,
    operation: u32,
    payload: Value,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    if out_response.is_null() {
        return OzmaStatus::InvalidArgument;
    }
    unsafe { *out_response = ptr::null_mut() };
    if client.is_null() {
        return OzmaStatus::InvalidArgument;
    }
    let Ok(bytes) = serde_json::to_vec(&payload) else {
        return OzmaStatus::Internal;
    };
    // SAFETY: payload storage stays live for this synchronous exchange.
    unsafe {
        ozma_client_exchange_json(client, operation, bytes.as_ptr(), bytes.len(), out_response)
    }
}

unsafe fn file_entry_cursor(cursor: *const OzmaFileEntryCursor) -> Result<Value, OzmaStatus> {
    if cursor.is_null() {
        return Ok(Value::Null);
    }
    // SAFETY: caller supplies a readable cursor for this call.
    let cursor = unsafe { &*cursor };
    // SAFETY: owner is a caller-owned readable byte range.
    let owner = unsafe { residency_string(cursor.owner, cursor.owner_len) }?;
    Ok(serde_json::json!({
        "owner": owner,
        "watermark": cursor.watermark,
        "after_sequence": cursor.after_sequence
    }))
}

unsafe fn file_entry_snapshot_cursor(
    cursor: *const OzmaFileEntrySnapshotCursor,
) -> Result<Value, OzmaStatus> {
    if cursor.is_null() {
        return Ok(Value::Null);
    }
    // SAFETY: caller supplies a readable cursor for this call.
    let cursor = unsafe { &*cursor };
    // SAFETY: both strings are caller-owned readable byte ranges.
    let owner = unsafe { residency_string(cursor.owner, cursor.owner_len) }?;
    let after_path = unsafe { residency_string(cursor.after_path, cursor.after_path_len) }?;
    Ok(serde_json::json!({
        "owner": owner,
        "entry_sequence": cursor.entry_sequence,
        "content_sequence": cursor.content_sequence,
        "after_path": after_path
    }))
}

/// Warm a bounded list of item revisions in the broker's process-local cache.
/// The returned JSON buffer has the broker's `WarmBatch` schema.
#[no_mangle]
/// # Safety
/// `client` and `out_response` must be valid handles/output storage. `items`
/// must reference `item_count` readable entries and each entry's byte range
/// must be readable for its declared length.
pub unsafe extern "C" fn ozma_ozmafs_residency_warm(
    client: *mut OzmaClient,
    items: *const OzmaResidencyWarmItem,
    item_count: usize,
    ttl_ms: u64,
    request_byte_limit: u64,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    ffi_status(|| {
        if client.is_null()
            || items.is_null()
            || item_count == 0
            || item_count > 64
            || out_response.is_null()
        {
            if !out_response.is_null() {
                unsafe { *out_response = ptr::null_mut() };
            }
            return OzmaStatus::InvalidArgument;
        }
        // SAFETY: caller supplies `item_count` readable entries.
        let items = unsafe { slice::from_raw_parts(items, item_count) };
        let mut encoded = Vec::with_capacity(item_count);
        for item in items {
            if item.has_revision > 1 {
                unsafe { *out_response = ptr::null_mut() };
                return OzmaStatus::InvalidArgument;
            }
            // SAFETY: item fields are caller-provided readable ranges.
            let name = match unsafe { residency_string(item.item, item.item_len) } {
                Ok(name) => name,
                Err(error) => {
                    unsafe { *out_response = ptr::null_mut() };
                    return error;
                }
            };
            let mut value = serde_json::json!({"item": name});
            if item.has_revision == 1 {
                value["revision"] = Value::from(item.revision);
            }
            encoded.push(value);
        }
        // SAFETY: output pointer checked above; nested exchange is synchronous.
        unsafe {
            residency_exchange(
                client,
                17,
                serde_json::json!({"items": encoded, "ttl_ms": ttl_ms, "request_byte_limit": request_byte_limit}),
                out_response,
            )
        }
    })
}

/// Read an item through a residency lease. The response JSON contains revision,
/// digest and the byte array, and is returned in an owned `ozma_buffer_t`.
#[no_mangle]
/// # Safety
/// `client`, `out_response`, and the token/item UTF-8 byte ranges must be valid
/// for this call; both token fields and item must be nonempty.
pub unsafe extern "C" fn ozma_ozmafs_residency_read(
    client: *mut OzmaClient,
    token_id: *const u8,
    token_id_len: usize,
    incarnation: *const u8,
    incarnation_len: usize,
    item: *const u8,
    item_len: usize,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    ffi_status(|| {
        if out_response.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        unsafe { *out_response = ptr::null_mut() };
        if client.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        // SAFETY: caller guarantees readable UTF-8 ranges.
        let (id, incarnation, item) = match unsafe {
            (
                residency_string(token_id, token_id_len),
                residency_string(incarnation, incarnation_len),
                residency_string(item, item_len),
            )
        } {
            (Ok(id), Ok(incarnation), Ok(item)) => (id, incarnation, item),
            (a, b, c) => {
                return a
                    .err()
                    .or_else(|| b.err())
                    .or_else(|| c.err())
                    .unwrap_or(OzmaStatus::InvalidArgument)
            }
        };
        unsafe {
            residency_exchange(
                client,
                18,
                serde_json::json!({"token":{"id":id,"incarnation":incarnation},"item":item}),
                out_response,
            )
        }
    })
}

/// Release a residency lease. Success returns the broker's `{"released":true}` JSON.
#[no_mangle]
/// # Safety
/// `client`, `out_response`, and both token UTF-8 byte ranges must be valid for
/// this call and nonempty.
pub unsafe extern "C" fn ozma_ozmafs_residency_release(
    client: *mut OzmaClient,
    token_id: *const u8,
    token_id_len: usize,
    incarnation: *const u8,
    incarnation_len: usize,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    ffi_status(|| {
        if out_response.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        unsafe { *out_response = ptr::null_mut() };
        if client.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        // SAFETY: caller guarantees readable UTF-8 ranges.
        let (id, incarnation) = match unsafe {
            (
                residency_string(token_id, token_id_len),
                residency_string(incarnation, incarnation_len),
            )
        } {
            (Ok(id), Ok(incarnation)) => (id, incarnation),
            (a, b) => {
                return a
                    .err()
                    .or_else(|| b.err())
                    .unwrap_or(OzmaStatus::InvalidArgument)
            }
        };
        unsafe {
            residency_exchange(
                client,
                19,
                serde_json::json!({"token":{"id":id,"incarnation":incarnation}}),
                out_response,
            )
        }
    })
}

/// Renew an active residency lease using broker-authenticated caller scope.
/// Success returns the broker's `{"deadline_ms": ...}` JSON.
#[no_mangle]
/// # Safety
/// `client`, `out_response`, and both token UTF-8 byte ranges must be valid for
/// this call and nonempty.
pub unsafe extern "C" fn ozma_ozmafs_residency_renew(
    client: *mut OzmaClient,
    token_id: *const u8,
    token_id_len: usize,
    incarnation: *const u8,
    incarnation_len: usize,
    ttl_ms: u64,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    ffi_status(|| {
        if out_response.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        unsafe { *out_response = ptr::null_mut() };
        if client.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        // SAFETY: caller guarantees readable UTF-8 ranges.
        let (id, incarnation) = match unsafe {
            (
                residency_string(token_id, token_id_len),
                residency_string(incarnation, incarnation_len),
            )
        } {
            (Ok(id), Ok(incarnation)) => (id, incarnation),
            (a, b) => {
                return a
                    .err()
                    .or_else(|| b.err())
                    .unwrap_or(OzmaStatus::InvalidArgument)
            }
        };
        unsafe {
            residency_exchange(
                client,
                32,
                serde_json::json!({
                    "token":{"id":id,"incarnation":incarnation},
                    "ttl_ms":ttl_ms
                }),
                out_response,
            )
        }
    })
}

/// Append opaque event bytes to the caller's broker-scoped log stream.
/// `payload` may be null only when `payload_len` is zero. The response is the
/// broker's append receipt in an owned buffer.
#[no_mangle]
/// # Safety
/// `client`, `out_response`, and the stream/payload ranges must be valid for
/// this call. The stream is a 1–128 byte ASCII identifier; payload is at most
/// 8192 bytes.
pub unsafe extern "C" fn ozma_ozmalog_append(
    client: *mut OzmaClient,
    stream: *const u8,
    stream_len: usize,
    payload: *const u8,
    payload_len: usize,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    ffi_status(|| {
        if out_response.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        unsafe { *out_response = ptr::null_mut() };
        if client.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        // SAFETY: caller provides the stated byte ranges for this call.
        let stream = match unsafe { log_stream(stream, stream_len) } {
            Ok(stream) => stream,
            Err(error) => return error,
        };
        // SAFETY: caller provides the stated byte range for this call.
        let payload = match unsafe { log_payload(payload, payload_len) } {
            Ok(payload) => payload,
            Err(error) => return error,
        };
        // SAFETY: output storage is checked and payload is synchronous.
        unsafe {
            log_exchange(
                client,
                20,
                serde_json::json!({"stream":stream,"payload":payload}),
                out_response,
            )
        }
    })
}

/// Append a record with an explicit previous-sequence precondition. Reusing
/// the same expected sequence and payload replays the latest receipt; stale or
/// future sequence values are rejected by the broker without appending.
#[no_mangle]
/// # Safety
/// `client`, `out_response`, and the stream/payload ranges must be valid for
/// this call. The stream is a 1–128 byte ASCII identifier; payload is at most
/// 8192 bytes.
pub unsafe extern "C" fn ozma_ozmalog_append_sequenced(
    client: *mut OzmaClient,
    stream: *const u8,
    stream_len: usize,
    expected_previous_sequence: u64,
    payload: *const u8,
    payload_len: usize,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    ffi_status(|| {
        if out_response.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        unsafe { *out_response = ptr::null_mut() };
        if client.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        let stream = match unsafe { log_stream(stream, stream_len) } {
            Ok(stream) => stream,
            Err(error) => return error,
        };
        let payload = match unsafe { log_payload(payload, payload_len) } {
            Ok(payload) => payload,
            Err(error) => return error,
        };
        unsafe {
            log_exchange(
                client,
                44,
                serde_json::json!({
                    "stream": stream,
                    "expected_previous_sequence": expected_previous_sequence,
                    "payload": payload
                }),
                out_response,
            )
        }
    })
}

/// Read the current sequence head for an append-authorized stream without
/// requiring the separate log-read grant.
#[no_mangle]
/// # Safety
/// `client`, `out_response`, and the stream range must be valid for this call.
/// The stream is a 1–128 byte ASCII identifier.
pub unsafe extern "C" fn ozma_ozmalog_head(
    client: *mut OzmaClient,
    stream: *const u8,
    stream_len: usize,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    ffi_status(|| {
        if out_response.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        unsafe { *out_response = ptr::null_mut() };
        if client.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        let stream = match unsafe { log_stream(stream, stream_len) } {
            Ok(stream) => stream,
            Err(error) => return error,
        };
        unsafe {
            log_exchange(
                client,
                45,
                serde_json::json!({"stream": stream}),
                out_response,
            )
        }
    })
}

/// Read a bounded page from the caller's broker-scoped log stream.
/// The response is the broker's LogPage JSON in an owned buffer.
#[no_mangle]
/// # Safety
/// `client`, `out_response`, and the stream range must be valid for this call.
/// `limit` must be 1 through 16.
pub unsafe extern "C" fn ozma_ozmalog_tail(
    client: *mut OzmaClient,
    stream: *const u8,
    stream_len: usize,
    after_sequence: u64,
    limit: u32,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    ffi_status(|| {
        if out_response.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        unsafe { *out_response = ptr::null_mut() };
        if client.is_null() || limit == 0 || limit > MAX_LOG_PAGE {
            return OzmaStatus::InvalidArgument;
        }
        // SAFETY: caller provides the stated stream byte range for this call.
        let stream = match unsafe { log_stream(stream, stream_len) } {
            Ok(stream) => stream,
            Err(error) => return error,
        };
        // SAFETY: output storage is checked and the exchange is synchronous.
        unsafe {
            log_exchange(
                client,
                21,
                serde_json::json!({"stream":stream,"after_sequence":after_sequence,"limit":limit}),
                out_response,
            )
        }
    })
}

/// Export a bounded page as the broker's NDJSON export record.
/// The response is returned as JSON in an owned buffer.
#[no_mangle]
/// # Safety
/// `client`, `out_response`, and the stream range must be valid for this call.
/// `limit` must be 1 through 16.
pub unsafe extern "C" fn ozma_ozmalog_export(
    client: *mut OzmaClient,
    stream: *const u8,
    stream_len: usize,
    after_sequence: u64,
    limit: u32,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    ffi_status(|| {
        if out_response.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        unsafe { *out_response = ptr::null_mut() };
        if client.is_null() || limit == 0 || limit > MAX_LOG_PAGE {
            return OzmaStatus::InvalidArgument;
        }
        // SAFETY: caller provides the stated stream byte range for this call.
        let stream = match unsafe { log_stream(stream, stream_len) } {
            Ok(stream) => stream,
            Err(error) => return error,
        };
        // SAFETY: output storage is checked and the exchange is synchronous.
        unsafe {
            log_exchange(
                client,
                22,
                serde_json::json!({"stream":stream,"after_sequence":after_sequence,"limit":limit}),
                out_response,
            )
        }
    })
}

/// Open a collaboration session using an existing broker operation (23).
/// Coordination is `0` for direct or `1` for arbitrated. The response remains
/// the broker's JSON containing the descriptor and opaque token.
#[no_mangle]
/// # Safety
/// `client`, `out_response`, and the item range must be valid for this call.
pub unsafe extern "C" fn ozma_ozmafs_session_open(
    client: *mut OzmaClient,
    item: *const u8,
    item_len: usize,
    coordination: u32,
    ttl_ms: u64,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    ffi_status(|| {
        if out_response.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        unsafe { *out_response = ptr::null_mut() };
        if coordination > 1 || ttl_ms == 0 {
            return OzmaStatus::InvalidArgument;
        }
        // SAFETY: caller provides the stated item range.
        let item = match unsafe { collaboration_string(item, item_len) } {
            Ok(value) => value,
            Err(error) => return error,
        };
        let coordination = if coordination == 0 {
            "direct"
        } else {
            "arbitrated"
        };
        // SAFETY: output was initialized and payload is held through exchange.
        unsafe {
            typed_exchange(
                client,
                23,
                serde_json::json!({"item": item, "coordination": coordination, "ttl_ms": ttl_ms}),
                out_response,
            )
        }
    })
}

/// Join a collaboration session using broker operation 24. Role is `0` for
/// editor or `1` for observer.
#[no_mangle]
/// # Safety
/// `client`, `token`, and `out_response` must be valid for this call.
pub unsafe extern "C" fn ozma_ozmafs_session_join(
    client: *mut OzmaClient,
    token: *const OzmaCollaborationToken,
    role: u32,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    ffi_status(|| {
        if role > 1 {
            if !out_response.is_null() {
                unsafe { *out_response = ptr::null_mut() };
            }
            return OzmaStatus::InvalidArgument;
        }
        // SAFETY: public caller supplies a valid token structure and ranges.
        let token = match unsafe { collaboration_token(token) } {
            Ok(value) => value,
            Err(error) => {
                if !out_response.is_null() {
                    unsafe { *out_response = ptr::null_mut() };
                }
                return error;
            }
        };
        let role = if role == 0 { "editor" } else { "observer" };
        // SAFETY: payload is held through the synchronous exchange.
        unsafe {
            typed_exchange(
                client,
                24,
                serde_json::json!({"token": token, "role": role}),
                out_response,
            )
        }
    })
}

/// Propose session-only edit bytes through broker operation 25.
#[no_mangle]
/// # Safety
/// `client`, `token`, `out_response`, and any nonempty bytes range must be valid.
pub unsafe extern "C" fn ozma_ozmafs_session_propose(
    client: *mut OzmaClient,
    token: *const OzmaCollaborationToken,
    bytes: *const u8,
    bytes_len: usize,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    ffi_status(|| {
        if out_response.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        unsafe { *out_response = ptr::null_mut() };
        if bytes_len > MAX_SESSION_EDIT_BYTES {
            return OzmaStatus::ResourceExhausted;
        }
        // SAFETY: public caller supplies a valid token structure and ranges.
        let token = match unsafe { collaboration_token(token) } {
            Ok(value) => value,
            Err(error) => return error,
        };
        let edit = if bytes_len == 0 {
            Vec::new()
        } else if bytes.is_null() {
            return OzmaStatus::InvalidArgument;
        } else {
            // SAFETY: caller provides `bytes_len` readable bytes.
            unsafe { slice::from_raw_parts(bytes, bytes_len) }.to_vec()
        };
        // SAFETY: payload is held through the synchronous exchange.
        unsafe {
            typed_exchange(
                client,
                25,
                serde_json::json!({"token": token, "bytes": edit}),
                out_response,
            )
        }
    })
}

unsafe fn collaboration_observe(
    client: *mut OzmaClient,
    token: *const OzmaCollaborationToken,
    after_sequence: u64,
    limit: u32,
    operation: u32,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    if out_response.is_null() {
        return OzmaStatus::InvalidArgument;
    }
    unsafe { *out_response = ptr::null_mut() };
    if limit == 0 || limit > MAX_SESSION_PAGE {
        return OzmaStatus::InvalidArgument;
    }
    // SAFETY: public caller supplies a valid token structure and ranges.
    let token = match unsafe { collaboration_token(token) } {
        Ok(value) => value,
        Err(error) => return error,
    };
    // SAFETY: payload is held through the synchronous exchange.
    unsafe {
        typed_exchange(
            client,
            operation,
            serde_json::json!({"token": token, "after_sequence": after_sequence, "limit": limit}),
            out_response,
        )
    }
}

/// Observe payload-free collaboration events through broker operation 26.
#[no_mangle]
/// # Safety
/// `client`, `token`, and `out_response` must be valid for this call.
pub unsafe extern "C" fn ozma_ozmafs_session_observe(
    client: *mut OzmaClient,
    token: *const OzmaCollaborationToken,
    after_sequence: u64,
    limit: u32,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    ffi_status(|| unsafe {
        collaboration_observe(client, token, after_sequence, limit, 26, out_response)
    })
}

/// Revoke a participant through broker operation 27.
#[no_mangle]
/// # Safety
/// `client`, `token`, `out_response`, and the participant range must be valid.
pub unsafe extern "C" fn ozma_ozmafs_session_revoke(
    client: *mut OzmaClient,
    token: *const OzmaCollaborationToken,
    participant: *const u8,
    participant_len: usize,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    ffi_status(|| {
        if out_response.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        unsafe { *out_response = ptr::null_mut() };
        // SAFETY: public caller supplies a valid token structure and ranges.
        let token = match unsafe { collaboration_token(token) } {
            Ok(value) => value,
            Err(error) => return error,
        };
        // SAFETY: caller provides the stated participant range.
        let participant = match unsafe { collaboration_string(participant, participant_len) } {
            Ok(value) => value,
            Err(error) => return error,
        };
        // SAFETY: payload is held through the synchronous exchange.
        unsafe {
            typed_exchange(
                client,
                27,
                serde_json::json!({"token": token, "participant": participant}),
                out_response,
            )
        }
    })
}

/// Close a collaboration session through broker operation 28.
#[no_mangle]
/// # Safety
/// `client`, `token`, and `out_response` must be valid for this call.
pub unsafe extern "C" fn ozma_ozmafs_session_close(
    client: *mut OzmaClient,
    token: *const OzmaCollaborationToken,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    ffi_status(|| {
        // SAFETY: public caller supplies a valid token structure and ranges.
        let token = match unsafe { collaboration_token(token) } {
            Ok(value) => value,
            Err(error) => {
                if !out_response.is_null() {
                    unsafe { *out_response = ptr::null_mut() };
                }
                return error;
            }
        };
        // SAFETY: payload is held through the synchronous exchange.
        unsafe {
            typed_exchange(
                client,
                28,
                serde_json::json!({"token": token}),
                out_response,
            )
        }
    })
}

/// Observe collaboration event payloads through broker operation 29. This
/// operation needs the separate negotiated payload-read capability and grant.
#[no_mangle]
/// # Safety
/// `client`, `token`, and `out_response` must be valid for this call.
pub unsafe extern "C" fn ozma_ozmafs_session_observe_payloads(
    client: *mut OzmaClient,
    token: *const OzmaCollaborationToken,
    after_sequence: u64,
    limit: u32,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    ffi_status(|| unsafe {
        collaboration_observe(client, token, after_sequence, limit, 29, out_response)
    })
}

/// Look up metadata for a canonical logical path through broker operation 35.
/// The response remains the broker's entry JSON in an owned buffer.
#[no_mangle]
/// # Safety
/// `client`, `out_response`, and the path range must be valid for this call.
pub unsafe extern "C" fn ozma_ozmafs_entry_lookup(
    client: *mut OzmaClient,
    path: *const u8,
    path_len: usize,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    ffi_status(|| {
        if out_response.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        unsafe { *out_response = ptr::null_mut() };
        // SAFETY: caller provides the declared path range.
        let path = match unsafe { residency_string(path, path_len) } {
            Ok(path) => path,
            Err(error) => return error,
        };
        // SAFETY: the request is valid for the synchronous exchange.
        unsafe { typed_exchange(client, 35, serde_json::json!({"path": path}), out_response) }
    })
}

/// Read a bounded metadata-only entry change page through broker operation 36.
/// A null cursor requests the first page; non-null cursors are opaque and must
/// preserve owner, watermark, and after-sequence from the previous response.
#[no_mangle]
/// # Safety
/// `client`, `out_response`, and any non-null cursor and owner range must be
/// valid for this call.
pub unsafe extern "C" fn ozma_ozmafs_entry_feed(
    client: *mut OzmaClient,
    cursor: *const OzmaFileEntryCursor,
    limit: u32,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    ffi_status(|| {
        if out_response.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        unsafe { *out_response = ptr::null_mut() };
        if limit == 0 || limit > 128 {
            return OzmaStatus::InvalidArgument;
        }
        // SAFETY: caller supplies an optional cursor and owner range.
        let cursor = match unsafe { file_entry_cursor(cursor) } {
            Ok(cursor) => cursor,
            Err(error) => return error,
        };
        // SAFETY: the request is valid for the synchronous exchange.
        unsafe {
            typed_exchange(
                client,
                36,
                serde_json::json!({"cursor": cursor, "limit": limit}),
                out_response,
            )
        }
    })
}

/// Read a bounded current file-entry snapshot page through broker operation 37.
/// A null cursor requests the first page; preserve all returned cursor fields.
#[no_mangle]
/// # Safety
/// `client`, `out_response`, and any non-null cursor and string ranges must be
/// valid for this call.
pub unsafe extern "C" fn ozma_ozmafs_entry_snapshot(
    client: *mut OzmaClient,
    cursor: *const OzmaFileEntrySnapshotCursor,
    limit: u32,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    ffi_status(|| {
        if out_response.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        unsafe { *out_response = ptr::null_mut() };
        if limit == 0 || limit > 128 {
            return OzmaStatus::InvalidArgument;
        }
        // SAFETY: caller supplies an optional cursor and its string ranges.
        let cursor = match unsafe { file_entry_snapshot_cursor(cursor) } {
            Ok(cursor) => cursor,
            Err(error) => return error,
        };
        // SAFETY: request is valid for the synchronous provider exchange.
        unsafe {
            typed_exchange(
                client,
                37,
                serde_json::json!({"cursor": cursor, "limit": limit}),
                out_response,
            )
        }
    })
}

/// Create or replace a file-entry mapping through broker operation 46.
/// The returned response buffer retains the provider's JSON receipt.
/// Exact retries of the same item, path, and replace values replay the same
/// request ID; change the payload to request a distinct operation.
#[no_mangle]
/// # Safety
/// `client`, `out_response`, and both string ranges must be valid for this
/// call. `replace` must be zero or one.
pub unsafe extern "C" fn ozma_ozmafs_entry_create(
    client: *mut OzmaClient,
    item: *const u8,
    item_len: usize,
    path: *const u8,
    path_len: usize,
    replace: u32,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    ffi_status(|| {
        if out_response.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        unsafe { *out_response = ptr::null_mut() };
        if replace > 1 {
            return OzmaStatus::InvalidArgument;
        }
        // SAFETY: caller provides the declared UTF-8 ranges.
        let (item, path) = match unsafe {
            (
                residency_string(item, item_len),
                residency_string(path, path_len),
            )
        } {
            (Ok(item), Ok(path)) => (item, path),
            (item, path) => {
                return item
                    .err()
                    .or_else(|| path.err())
                    .unwrap_or(OzmaStatus::InvalidArgument)
            }
        };
        // SAFETY: payload storage remains live during the synchronous call.
        unsafe {
            typed_exchange(
                client,
                46,
                serde_json::json!({"item":item,"path":path,"replace":replace != 0}),
                out_response,
            )
        }
    })
}

/// Move or replace a file-entry mapping through broker operation 47.
/// The returned response buffer retains the provider's JSON receipt.
/// Exact retries of the same from, to, and replace values replay the same
/// request ID; change the payload to request a distinct operation.
#[no_mangle]
/// # Safety
/// `client`, `out_response`, and both path ranges must be valid for this call.
/// `replace` must be zero or one.
pub unsafe extern "C" fn ozma_ozmafs_entry_move(
    client: *mut OzmaClient,
    from: *const u8,
    from_len: usize,
    to: *const u8,
    to_len: usize,
    replace: u32,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    ffi_status(|| {
        if out_response.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        unsafe { *out_response = ptr::null_mut() };
        if replace > 1 {
            return OzmaStatus::InvalidArgument;
        }
        // SAFETY: caller provides the declared UTF-8 ranges.
        let (from, to) = match unsafe {
            (
                residency_string(from, from_len),
                residency_string(to, to_len),
            )
        } {
            (Ok(from), Ok(to)) => (from, to),
            (from, to) => {
                return from
                    .err()
                    .or_else(|| to.err())
                    .unwrap_or(OzmaStatus::InvalidArgument)
            }
        };
        // SAFETY: payload storage remains live during the synchronous call.
        unsafe {
            typed_exchange(
                client,
                47,
                serde_json::json!({"from":from,"to":to,"replace":replace != 0}),
                out_response,
            )
        }
    })
}

#[no_mangle]
pub extern "C" fn ozma_sdk_abi_version() -> u32 {
    ABI_VERSION
}

/// Negotiate a consumer's requested ABI version with this library.
///
/// Compatibility is exact-major and forward-minor: this library accepts a
/// requested minor version no newer than its own and reports its supported
/// version. It never claims compatibility across a major-version boundary.
///
/// # Safety
/// `out_supported_version` must point to writable storage for one `u32`.
#[no_mangle]
pub unsafe extern "C" fn ozma_sdk_negotiate_abi(
    requested_version: u32,
    out_supported_version: *mut u32,
) -> OzmaStatus {
    if out_supported_version.is_null() {
        return OzmaStatus::InvalidArgument;
    }
    // SAFETY: the caller promises a writable output slot.
    unsafe { *out_supported_version = 0 };
    if !abi_version_supported(requested_version) {
        return OzmaStatus::AbiMismatch;
    }
    // SAFETY: the output slot was checked and initialized above.
    unsafe { *out_supported_version = ABI_VERSION };
    OzmaStatus::Ok
}

/// Create a transport wrapper. The provider is borrowed by value, while its
/// `user_data` must remain valid until `ozma_client_destroy`. This function
/// does not create an app identity, session, or capability grant.
///
/// # Safety
/// `provider` must point to a readable `OzmaProviderV1`, and `out_client` must
/// point to writable storage for one client pointer.
#[no_mangle]
pub unsafe extern "C" fn ozma_client_create(
    provider: *const OzmaProviderV1,
    out_client: *mut *mut OzmaClient,
) -> OzmaStatus {
    ffi_status(|| {
        if out_client.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        // SAFETY: caller provides a writable output slot by contract.
        unsafe { *out_client = ptr::null_mut() };
        if provider.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        // SAFETY: provider is a readable v1 struct supplied by the caller.
        let provider = unsafe { ptr::read(provider) };
        if !abi_version_supported(provider.abi_version)
            || provider.struct_size < std::mem::size_of::<OzmaProviderV1>() as u32
        {
            return OzmaStatus::AbiMismatch;
        }
        if provider.exchange.is_none() || provider.release.is_none() {
            return OzmaStatus::InvalidArgument;
        }
        let client = Box::new(OzmaClient { provider });
        // SAFETY: out_client was checked and caller owns this handle after return.
        unsafe { *out_client = Box::into_raw(client) };
        OzmaStatus::Ok
    })
}

/// Send one JSON payload through the embedding host's transport provider.
/// The host broker must authenticate the process and authorize `operation`;
/// this ABI has no caller-controlled identity or permissions parameters.
///
/// # Safety
/// `client` must be a live handle created by this library, `request_json` must
/// point to `request_len` readable bytes, and `out_response` must point to
/// writable storage for one response pointer.
#[no_mangle]
pub unsafe extern "C" fn ozma_client_exchange_json(
    client: *mut OzmaClient,
    operation: u32,
    request_json: *const u8,
    request_len: usize,
    out_response: *mut *mut OzmaBuffer,
) -> OzmaStatus {
    ffi_status(|| {
        if out_response.is_null() {
            return OzmaStatus::InvalidArgument;
        }
        // SAFETY: caller provides a writable output slot by contract.
        unsafe { *out_response = ptr::null_mut() };
        if client.is_null() || request_json.is_null() || request_len == 0 {
            return OzmaStatus::InvalidArgument;
        }
        if request_len > MAX_JSON_BYTES {
            return OzmaStatus::MessageTooLarge;
        }
        // SAFETY: client is a live handle created by `ozma_client_create`.
        let client = unsafe { &*client };
        if !operation_is_supported_for_abi(operation, client.provider.abi_version) {
            return OzmaStatus::UnsupportedOperation;
        }
        // SAFETY: caller promises request_json points to request_len readable bytes.
        let request = unsafe { slice::from_raw_parts(request_json, request_len) };
        // Match the local broker's parser: duplicate keys, including nested
        // duplicates, are invalid rather than silently taking the last value.
        if parse_strict_json(request).is_err() {
            return OzmaStatus::InvalidJson;
        }
        let exchange = client.provider.exchange.expect("validated provider");
        let release = client.provider.release.expect("validated provider");
        let mut response_ptr = ptr::null_mut();
        let mut response_len = 0usize;
        // SAFETY: pointers are valid for this call; the provider owns any
        // returned buffer until `release` is called below.
        let provider_status = unsafe {
            exchange(
                client.provider.user_data,
                operation,
                request.as_ptr(),
                request.len(),
                &mut response_ptr,
                &mut response_len,
            )
        };
        let status = status_from_i32(provider_status);
        if status != OzmaStatus::Ok {
            if !response_ptr.is_null() {
                // SAFETY: provider contract transfers this buffer to the
                // wrapper and requires its release callback for every result.
                unsafe { release(client.provider.user_data, response_ptr, response_len) };
            }
            return status;
        }
        if response_ptr.is_null() || response_len == 0 {
            if !response_ptr.is_null() {
                // SAFETY: provider returned a non-null buffer; release it even
                // when the accompanying length is malformed.
                unsafe { release(client.provider.user_data, response_ptr, response_len) };
            }
            return OzmaStatus::ProviderError;
        }
        if response_len > MAX_JSON_BYTES {
            // SAFETY: non-null response is owned by the provider until released.
            unsafe { release(client.provider.user_data, response_ptr, response_len) };
            return OzmaStatus::MessageTooLarge;
        }
        // SAFETY: provider promises the returned buffer is readable to its
        // declared length until release is called.
        let response = unsafe { slice::from_raw_parts(response_ptr, response_len) };
        if parse_strict_json(response).is_err() {
            // SAFETY: release provider-owned response on validation failure.
            unsafe { release(client.provider.user_data, response_ptr, response_len) };
            return OzmaStatus::InvalidJson;
        }
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(response_len).is_err() {
            // SAFETY: release provider-owned response on allocation failure.
            unsafe { release(client.provider.user_data, response_ptr, response_len) };
            return OzmaStatus::OutOfMemory;
        }
        bytes.extend_from_slice(response);
        // SAFETY: release provider-owned response after copying it.
        unsafe { release(client.provider.user_data, response_ptr, response_len) };
        let buffer = Box::new(OzmaBuffer { bytes });
        // SAFETY: output slot was checked and caller owns the result handle.
        unsafe { *out_response = Box::into_raw(buffer) };
        OzmaStatus::Ok
    })
}

#[no_mangle]
/// # Safety
/// A non-null `buffer` must be a live handle returned by this library.
pub unsafe extern "C" fn ozma_buffer_data(buffer: *const OzmaBuffer) -> *const u8 {
    if buffer.is_null() {
        return ptr::null();
    }
    // SAFETY: caller provides a live buffer handle.
    unsafe { (*buffer).bytes.as_ptr() }
}

#[no_mangle]
/// # Safety
/// A non-null `buffer` must be a live handle returned by this library.
pub unsafe extern "C" fn ozma_buffer_len(buffer: *const OzmaBuffer) -> usize {
    if buffer.is_null() {
        return 0;
    }
    // SAFETY: caller provides a live buffer handle.
    unsafe { (*buffer).bytes.len() }
}

#[no_mangle]
/// # Safety
/// `buffer` must be null or a live unique handle returned by this library that
/// has not already been destroyed.
pub unsafe extern "C" fn ozma_buffer_destroy(buffer: *mut OzmaBuffer) {
    if !buffer.is_null() {
        // SAFETY: this consumes a unique handle returned by this library.
        unsafe { drop(Box::from_raw(buffer)) };
    }
}

#[no_mangle]
/// # Safety
/// `client` must be null or a live unique handle returned by this library that
/// has not already been destroyed.
pub unsafe extern "C" fn ozma_client_destroy(client: *mut OzmaClient) {
    if !client.is_null() {
        // SAFETY: this consumes a unique handle returned by this library.
        unsafe { drop(Box::from_raw(client)) };
    }
}

fn operation_is_supported(code: u32) -> bool {
    (1..=37).contains(&code) || (44..=47).contains(&code)
}

fn operation_is_supported_for_abi(code: u32, provider_abi: u32) -> bool {
    operation_is_supported(code)
        && (code <= 34
            || ((35..=36).contains(&code) && provider_abi >> 16 == 1 && provider_abi as u16 >= 12)
            || (code == 37 && provider_abi >> 16 == 1 && provider_abi as u16 >= 15)
            || ((44..=45).contains(&code) && provider_abi >> 16 == 1 && provider_abi as u16 >= 16)
            || ((46..=47).contains(&code) && provider_abi >> 16 == 1 && provider_abi as u16 >= 17))
}

fn abi_version_supported(requested: u32) -> bool {
    requested >> 16 == ABI_VERSION >> 16 && requested as u16 <= ABI_VERSION as u16
}

/// Parse JSON while rejecting duplicate keys at every nesting depth. This is
/// kept in the SDK crate so building the transport ABI does not pull in the
/// Linux daemon and its platform-specific broker implementation.
fn parse_strict_json(bytes: &[u8]) -> Result<Value, serde_json::Error> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = StrictValue::deserialize(&mut deserializer)?.0;
    deserializer.end()?;
    Ok(value)
}

struct StrictValue(Value);
impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = StrictValue;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON without duplicate object keys")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Bool(v)))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Number(Number::from(v))))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Number(Number::from(v))))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                Number::from_f64(v)
                    .map(Value::Number)
                    .map(StrictValue)
                    .ok_or_else(|| E::custom("invalid number"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::String(v.to_owned())))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::String(v)))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(value) = seq.next_element::<StrictValue>()? {
                    values.push(value.0);
                }
                Ok(StrictValue(Value::Array(values)))
            }
            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut values = Map::new();
                while let Some((key, value)) = map.next_entry::<String, StrictValue>()? {
                    if values.contains_key(&key) {
                        return Err(de::Error::custom("duplicate object key"));
                    }
                    values.insert(key, value.0);
                }
                Ok(StrictValue(Value::Object(values)))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

fn status_from_i32(value: i32) -> OzmaStatus {
    match value {
        0 => OzmaStatus::Ok,
        1 => OzmaStatus::InvalidArgument,
        2 => OzmaStatus::AbiMismatch,
        3 => OzmaStatus::UnsupportedOperation,
        4 => OzmaStatus::MessageTooLarge,
        5 => OzmaStatus::ProviderError,
        6 => OzmaStatus::Denied,
        7 => OzmaStatus::Unavailable,
        8 => OzmaStatus::InvalidJson,
        9 => OzmaStatus::OutOfMemory,
        10 => OzmaStatus::Internal,
        11 => OzmaStatus::Conflict,
        12 => OzmaStatus::NotFound,
        13 => OzmaStatus::ResourceExhausted,
        14 => OzmaStatus::Uncertain,
        _ => OzmaStatus::ProviderError,
    }
}

fn ffi_status(call: impl FnOnce() -> OzmaStatus) -> OzmaStatus {
    catch_unwind(AssertUnwindSafe(call)).unwrap_or(OzmaStatus::Internal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_json_accepts_normal_values_and_rejects_nested_duplicate_keys() {
        assert_eq!(
            parse_strict_json(br#"{"outer":[{"ok":true},null]}"#).unwrap(),
            serde_json::json!({"outer":[{"ok":true},null]})
        );
        assert!(parse_strict_json(br#"{"outer":{"x":1,"x":2}}"#).is_err());
        assert!(parse_strict_json(br#"{} trailing"#).is_err());
    }

    #[test]
    fn stable_operation_numbers_are_bounded() {
        assert!(operation_is_supported(1));
        assert!(operation_is_supported(6));
        assert!(operation_is_supported(7));
        assert!(operation_is_supported(12));
        assert!(operation_is_supported(13));
        assert!(operation_is_supported(14));
        assert!(operation_is_supported(15));
        assert!(operation_is_supported(16));
        assert!(!operation_is_supported(0));
        assert!(operation_is_supported(17));
        assert!(operation_is_supported(18));
        assert!(operation_is_supported(19));
        assert!(operation_is_supported(20));
        assert!(operation_is_supported(21));
        assert!(operation_is_supported(22));
        assert!(operation_is_supported(23));
        assert!(operation_is_supported(24));
        assert!(operation_is_supported(25));
        assert!(operation_is_supported(26));
        assert!(operation_is_supported(27));
        assert!(operation_is_supported(28));
        assert!(operation_is_supported(29));
        assert!(operation_is_supported(30));
        assert!(operation_is_supported(31));
        assert!(operation_is_supported(32));
        assert!(operation_is_supported(33));
        assert!(operation_is_supported(34));
        assert!(operation_is_supported(35));
        assert!(operation_is_supported(36));
        assert!(operation_is_supported(37));
        assert!(operation_is_supported(44));
        assert!(operation_is_supported(45));
        assert!(operation_is_supported(46));
        assert!(operation_is_supported(47));
        assert!(!operation_is_supported(38));
        assert!(!operation_is_supported(43));
    }

    #[test]
    fn entry_operations_require_abi_1_12_provider() {
        assert!(!operation_is_supported_for_abi(35, 0x0001_000b));
        assert!(!operation_is_supported_for_abi(36, 0x0001_000b));
        assert!(operation_is_supported_for_abi(35, 0x0001_000c));
        assert!(operation_is_supported_for_abi(36, 0x0001_000c));
        assert!(operation_is_supported_for_abi(35, 0x0001_000d));
        assert!(operation_is_supported_for_abi(36, 0x0001_000d));
        assert!(!operation_is_supported_for_abi(37, 0x0001_000c));
        assert!(!operation_is_supported_for_abi(37, 0x0001_000e));
        assert!(operation_is_supported_for_abi(37, 0x0001_000f));
        assert!(!operation_is_supported_for_abi(44, 0x0001_000f));
        assert!(!operation_is_supported_for_abi(45, 0x0001_000f));
        assert!(operation_is_supported_for_abi(44, 0x0001_0010));
        assert!(operation_is_supported_for_abi(45, 0x0001_0010));
        assert!(!operation_is_supported_for_abi(46, 0x0001_0010));
        assert!(!operation_is_supported_for_abi(47, 0x0001_0010));
        assert!(operation_is_supported_for_abi(46, 0x0001_0011));
        assert!(operation_is_supported_for_abi(47, 0x0001_0011));
    }

    #[test]
    fn abi_negotiation_accepts_older_minor_and_rejects_newer_or_other_major() {
        assert!(abi_version_supported(0x0001_0001));
        assert!(abi_version_supported(0x0001_0000));
        assert!(abi_version_supported(0x0001_0006));
        assert!(abi_version_supported(0x0001_0007));
        assert!(abi_version_supported(0x0001_0008));
        assert!(abi_version_supported(0x0001_0009));
        assert!(abi_version_supported(0x0001_000a));
        assert!(abi_version_supported(0x0001_000b));
        assert!(abi_version_supported(0x0001_000c));
        assert!(abi_version_supported(0x0001_000d));
        assert!(abi_version_supported(0x0001_000e));
        assert!(abi_version_supported(0x0001_000f));
        assert_eq!(ABI_VERSION, 0x0001_0011);
        assert!(abi_version_supported(0x0001_0010));
        assert!(abi_version_supported(0x0001_0011));
        assert!(!abi_version_supported(0x0001_0012));
        assert!(!abi_version_supported(0x0002_0000));
        assert!(!abi_version_supported(0x0000_0000));
    }

    #[test]
    fn shared_wire_vector_matches_abi_version_negotiation() {
        let vectors: Value =
            serde_json::from_str(include_str!("../contracts/wire-vectors-v1.json")).unwrap();
        assert_eq!(vectors["contract_version"], 1);
        let abi = &vectors["abi_version"];
        assert_eq!(abi["current"].as_u64(), Some(ABI_VERSION as u64));
        for case in abi["cases"].as_array().unwrap() {
            let requested = case["requested"].as_u64().unwrap() as u32;
            let compatible = abi_version_supported(requested);
            assert_eq!(compatible, case["status"] == "ok");
            let supported = if compatible { ABI_VERSION } else { 0 };
            assert_eq!(case["supported"].as_u64(), Some(supported as u64));
        }
    }

    #[test]
    fn provider_statuses_preserve_extended_broker_faults() {
        for status in [
            OzmaStatus::InvalidArgument,
            OzmaStatus::AbiMismatch,
            OzmaStatus::UnsupportedOperation,
            OzmaStatus::MessageTooLarge,
            OzmaStatus::ProviderError,
            OzmaStatus::Denied,
            OzmaStatus::Unavailable,
            OzmaStatus::InvalidJson,
            OzmaStatus::OutOfMemory,
            OzmaStatus::Internal,
            OzmaStatus::Conflict,
            OzmaStatus::NotFound,
            OzmaStatus::ResourceExhausted,
            OzmaStatus::Uncertain,
        ] {
            assert_eq!(status_from_i32(status as i32), status);
        }
        assert_eq!(status_from_i32(-1), OzmaStatus::ProviderError);
        assert_eq!(status_from_i32(i32::MAX), OzmaStatus::ProviderError);
        assert_eq!(
            status_from_i32(OzmaStatus::Conflict as i32),
            OzmaStatus::Conflict
        );
        assert_eq!(
            status_from_i32(OzmaStatus::NotFound as i32),
            OzmaStatus::NotFound
        );
        assert_eq!(
            status_from_i32(OzmaStatus::ResourceExhausted as i32),
            OzmaStatus::ResourceExhausted
        );
        assert_eq!(
            status_from_i32(OzmaStatus::Uncertain as i32),
            OzmaStatus::Uncertain
        );
    }
}
