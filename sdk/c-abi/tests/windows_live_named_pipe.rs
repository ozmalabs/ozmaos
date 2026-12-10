#![cfg(windows)]

use ozmaos_sdk_abi::{
    ozma_buffer_data, ozma_buffer_destroy, ozma_buffer_len, ozma_client_create,
    ozma_client_destroy, ozma_client_exchange_json,
    windows_pipe_provider::{
        ozma_windows_pipe_provider_create, ozma_windows_pipe_provider_descriptor,
        ozma_windows_pipe_provider_destroy, OzmaWindowsPipeProvider,
    },
    OzmaBuffer, OzmaClient, OzmaStatus,
};
use serde_json::{json, Value};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FlushFileBuffers, ReadFile, WriteFile, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

static NEXT_PIPE: AtomicU64 = AtomicU64::new(1);

fn read_exact(handle: HANDLE, mut output: &mut [u8]) {
    while !output.is_empty() {
        let mut read = 0;
        let ok = unsafe {
            ReadFile(
                handle,
                output.as_mut_ptr(),
                output.len() as u32,
                &mut read,
                ptr::null_mut(),
            )
        };
        assert_ne!(ok, 0, "ReadFile failed: {}", unsafe { GetLastError() });
        assert_ne!(read, 0, "named pipe closed during read");
        output = &mut output[read as usize..];
    }
}

fn write_all(handle: HANDLE, mut input: &[u8]) {
    while !input.is_empty() {
        let mut written = 0;
        let ok = unsafe {
            WriteFile(
                handle,
                input.as_ptr(),
                input.len() as u32,
                &mut written,
                ptr::null_mut(),
            )
        };
        assert_ne!(ok, 0, "WriteFile failed: {}", unsafe { GetLastError() });
        assert_ne!(written, 0, "named pipe made no write progress");
        input = &input[written as usize..];
    }
}

fn exchange_over_live_pipe(result: Value) -> (OzmaStatus, Option<Vec<u8>>) {
    let path = format!(
        r"\\.\pipe\ozmaos-sdk-test-{}-{}",
        std::process::id(),
        NEXT_PIPE.fetch_add(1, Ordering::Relaxed)
    );
    let wide_path: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let expected_result = result.clone();
    let server = thread::spawn(move || {
        let handle = unsafe {
            CreateNamedPipeW(
                wide_path.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                ptr::null(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let _ = ready_tx.send(Err(unsafe { GetLastError() }));
            return;
        }
        ready_tx.send(Ok(())).unwrap();
        let connected = unsafe { ConnectNamedPipe(handle, ptr::null_mut()) } != 0
            || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
        assert!(connected, "ConnectNamedPipe failed: {}", unsafe {
            GetLastError()
        });

        let mut request_len = [0; 4];
        read_exact(handle, &mut request_len);
        let request_len = u32::from_be_bytes(request_len) as usize;
        assert!((1..=64 * 1024).contains(&request_len));
        let mut request_bytes = vec![0; request_len];
        read_exact(handle, &mut request_bytes);
        let request: Value = serde_json::from_slice(&request_bytes).unwrap();
        assert_eq!(request["protocol_version"], 1);
        assert_eq!(request["operation"], "settings_get");
        assert_eq!(request["payload"], json!({"key":"theme"}));
        let request_id = request["request_id"].as_str().unwrap();
        let response = serde_json::to_vec(&json!({
            "protocol_version": 1,
            "request_id": request_id,
            "result": expected_result,
        }))
        .unwrap();
        write_all(handle, &(response.len() as u32).to_be_bytes());
        write_all(handle, &response);
        unsafe {
            // Keep the pipe connected until the client has consumed the
            // response. Disconnecting immediately after WriteFile can discard
            // unread data (and races the client's overlapped read).
            assert_ne!(
                FlushFileBuffers(handle),
                0,
                "FlushFileBuffers failed: {}",
                GetLastError()
            );
            DisconnectNamedPipe(handle);
            CloseHandle(handle);
        }
    });
    ready_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("pipe server startup timed out")
        .unwrap_or_else(|error| panic!("CreateNamedPipeW failed: {error}"));

    let mut provider: *mut OzmaWindowsPipeProvider = ptr::null_mut();
    let status = unsafe {
        ozma_windows_pipe_provider_create(path.as_ptr(), path.len(), 2_000, &mut provider)
    };
    assert_eq!(status, OzmaStatus::Ok);
    let descriptor = unsafe { ozma_windows_pipe_provider_descriptor(provider) };
    let mut client: *mut OzmaClient = ptr::null_mut();
    assert_eq!(
        unsafe { ozma_client_create(descriptor, &mut client) },
        OzmaStatus::Ok
    );
    let request = br#"{"key":"theme"}"#;
    let mut response = ptr::null_mut();
    let status = unsafe {
        ozma_client_exchange_json(client, 5, request.as_ptr(), request.len(), &mut response)
    };
    let bytes = if response.is_null() {
        None
    } else {
        let len = unsafe { ozma_buffer_len(response) };
        let data = unsafe { std::slice::from_raw_parts(ozma_buffer_data(response), len) };
        let owned = data.to_vec();
        unsafe { ozma_buffer_destroy(response) };
        Some(owned)
    };
    unsafe {
        ozma_client_destroy(client);
        ozma_windows_pipe_provider_destroy(provider);
    }
    server.join().unwrap();
    (status, bytes)
}

#[test]
fn live_named_pipe_round_trips_response_payload() {
    let (status, response) = exchange_over_live_pipe(json!({"Ok":{"value":"dark"}}));
    assert_eq!(status, OzmaStatus::Ok);
    assert_eq!(response, Some(br#"{"value":"dark"}"#.to_vec()));
}

#[test]
fn live_named_pipe_maps_broker_fault_to_typed_status() {
    let (status, response) = exchange_over_live_pipe(json!({"Err":"denied"}));
    assert_eq!(status, OzmaStatus::Denied);
    assert_eq!(response, None);
}

#[test]
fn live_named_pipe_rejects_duplicate_key_response_without_buffer() {
    let path = format!(
        r"\\.\pipe\ozmaos-sdk-malformed-{}-{}",
        std::process::id(),
        NEXT_PIPE.fetch_add(1, Ordering::Relaxed)
    );
    let wide_path: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let server = thread::spawn(move || {
        let handle = unsafe {
            CreateNamedPipeW(
                wide_path.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                ptr::null(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let _ = ready_tx.send(Err(unsafe { GetLastError() }));
            return;
        }
        ready_tx.send(Ok(())).unwrap();
        let connected = unsafe { ConnectNamedPipe(handle, ptr::null_mut()) } != 0
            || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
        assert!(connected, "ConnectNamedPipe failed: {}", unsafe {
            GetLastError()
        });

        let mut request_len = [0; 4];
        read_exact(handle, &mut request_len);
        let request_len = u32::from_be_bytes(request_len) as usize;
        assert!((1..=64 * 1024).contains(&request_len));
        let mut request_bytes = vec![0; request_len];
        read_exact(handle, &mut request_bytes);
        let request: Value = serde_json::from_slice(&request_bytes).unwrap();
        assert_eq!(request["protocol_version"], 1);
        assert_eq!(request["operation"], "settings_get");

        let response = br#"{"protocol_version":1,"protocol_version":1,"request_id":"duplicate","result":{"Ok":{"value":"dark"}}}"#;
        write_all(handle, &(response.len() as u32).to_be_bytes());
        write_all(handle, response);
        assert_ne!(unsafe { FlushFileBuffers(handle) }, 0);
        unsafe {
            DisconnectNamedPipe(handle);
            CloseHandle(handle);
        }
    });
    ready_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("pipe server startup timed out")
        .unwrap_or_else(|error| panic!("CreateNamedPipeW failed: {error}"));

    let mut provider: *mut OzmaWindowsPipeProvider = ptr::null_mut();
    assert_eq!(
        unsafe {
            ozma_windows_pipe_provider_create(path.as_ptr(), path.len(), 2_000, &mut provider)
        },
        OzmaStatus::Ok
    );
    let descriptor = unsafe { ozma_windows_pipe_provider_descriptor(provider) };
    let mut client: *mut OzmaClient = ptr::null_mut();
    assert_eq!(
        unsafe { ozma_client_create(descriptor, &mut client) },
        OzmaStatus::Ok
    );

    let request = br#"{"key":"theme"}"#;
    let mut response: *mut OzmaBuffer = ptr::dangling_mut();
    let status = unsafe {
        ozma_client_exchange_json(client, 5, request.as_ptr(), request.len(), &mut response)
    };
    unsafe {
        ozma_client_destroy(client);
        ozma_windows_pipe_provider_destroy(provider);
    }
    server.join().unwrap();
    assert_eq!(status, OzmaStatus::InvalidJson);
    assert!(
        response.is_null(),
        "malformed response must not escape to caller"
    );
}

#[test]
fn live_named_pipe_exact_settings_put_retry_recovers_lost_reply() {
    let path = format!(
        r"\\.\pipe\ozmaos-sdk-replay-{}-{}",
        std::process::id(),
        NEXT_PIPE.fetch_add(1, Ordering::Relaxed)
    );
    let wide_path: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let payload = json!({"key":"theme","value":"dark","expected_revision":0});
    let expected_payload = payload.clone();
    let server = thread::spawn(move || {
        let mut previous_request_id = None;
        let replay_receipt = json!({"receipt":"settings-write-1","revision":1});

        for attempt in 0..2 {
            let handle = unsafe {
                CreateNamedPipeW(
                    wide_path.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    PIPE_UNLIMITED_INSTANCES,
                    64 * 1024,
                    64 * 1024,
                    0,
                    ptr::null(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                if attempt == 0 {
                    let _ = ready_tx.send(Err(unsafe { GetLastError() }));
                }
                panic!("CreateNamedPipeW failed: {}", unsafe { GetLastError() });
            }
            if attempt == 0 {
                ready_tx.send(Ok(())).unwrap();
            }
            let connected = unsafe { ConnectNamedPipe(handle, ptr::null_mut()) } != 0
                || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
            assert!(connected, "ConnectNamedPipe failed: {}", unsafe {
                GetLastError()
            });

            let mut request_len = [0; 4];
            read_exact(handle, &mut request_len);
            let request_len = u32::from_be_bytes(request_len) as usize;
            assert!((1..=64 * 1024).contains(&request_len));
            let mut request_bytes = vec![0; request_len];
            read_exact(handle, &mut request_bytes);
            let request: Value = serde_json::from_slice(&request_bytes).unwrap();
            assert_eq!(request["protocol_version"], 1);
            assert_eq!(request["operation"], "settings_put");
            assert_eq!(request["payload"], expected_payload);
            let request_id = request["request_id"].as_str().unwrap().to_owned();

            if attempt == 0 {
                // The fake broker records the receipt before dropping the
                // response, modeling a committed write with a lost reply.
                previous_request_id = Some(request_id);
            } else {
                assert_eq!(Some(request_id.clone()), previous_request_id);
                let response = serde_json::to_vec(&json!({
                    "protocol_version": 1,
                    "request_id": request_id,
                    "result": {"Ok": replay_receipt.clone()},
                }))
                .unwrap();
                write_all(handle, &(response.len() as u32).to_be_bytes());
                write_all(handle, &response);
                assert_ne!(unsafe { FlushFileBuffers(handle) }, 0);
            }
            unsafe {
                DisconnectNamedPipe(handle);
                CloseHandle(handle);
            }
        }
    });
    ready_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("pipe server startup timed out")
        .unwrap_or_else(|error| panic!("CreateNamedPipeW failed: {error}"));

    let mut provider: *mut OzmaWindowsPipeProvider = ptr::null_mut();
    assert_eq!(
        unsafe {
            ozma_windows_pipe_provider_create(path.as_ptr(), path.len(), 2_000, &mut provider)
        },
        OzmaStatus::Ok
    );
    let descriptor = unsafe { ozma_windows_pipe_provider_descriptor(provider) };
    let mut client: *mut OzmaClient = ptr::null_mut();
    assert_eq!(
        unsafe { ozma_client_create(descriptor, &mut client) },
        OzmaStatus::Ok
    );
    let request = serde_json::to_vec(&payload).unwrap();

    let mut first_response = ptr::null_mut();
    let first_status = unsafe {
        ozma_client_exchange_json(
            client,
            6,
            request.as_ptr(),
            request.len(),
            &mut first_response,
        )
    };
    assert_eq!(first_status, OzmaStatus::Unavailable);
    assert!(first_response.is_null());

    let mut replay_response = ptr::null_mut();
    let replay_status = unsafe {
        ozma_client_exchange_json(
            client,
            6,
            request.as_ptr(),
            request.len(),
            &mut replay_response,
        )
    };
    assert_eq!(replay_status, OzmaStatus::Ok);
    assert!(!replay_response.is_null());
    let response_len = unsafe { ozma_buffer_len(replay_response) };
    let response_bytes = unsafe {
        std::slice::from_raw_parts(ozma_buffer_data(replay_response), response_len).to_vec()
    };
    unsafe {
        ozma_buffer_destroy(replay_response);
        ozma_client_destroy(client);
        ozma_windows_pipe_provider_destroy(provider);
    }
    server.join().unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&response_bytes).unwrap(),
        replay_receipt_value()
    );
}

fn replay_receipt_value() -> Value {
    json!({"receipt":"settings-write-1","revision":1})
}

#[test]
fn live_named_pipe_timeout_bounds_stalled_response_and_closes_pipe() {
    const TIMEOUT_MS: u32 = 250;
    let path = format!(
        r"\\.\pipe\ozmaos-sdk-timeout-{}-{}",
        std::process::id(),
        NEXT_PIPE.fetch_add(1, Ordering::Relaxed)
    );
    let wide_path: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let server = thread::spawn(move || {
        let handle = unsafe {
            CreateNamedPipeW(
                wide_path.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                ptr::null(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let _ = ready_tx.send(Err(unsafe { GetLastError() }));
            return;
        }
        ready_tx.send(Ok(())).unwrap();
        let connected = unsafe { ConnectNamedPipe(handle, ptr::null_mut()) } != 0
            || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
        assert!(connected, "ConnectNamedPipe failed: {}", unsafe {
            GetLastError()
        });

        let mut request_len = [0; 4];
        read_exact(handle, &mut request_len);
        let request_len = u32::from_be_bytes(request_len) as usize;
        assert!((1..=64 * 1024).contains(&request_len));
        let mut request_bytes = vec![0; request_len];
        read_exact(handle, &mut request_bytes);
        let request: Value = serde_json::from_slice(&request_bytes).unwrap();
        assert_eq!(request["operation"], "settings_get");
        assert_eq!(request["payload"], json!({"key":"theme"}));

        // Keep the connected server handle open without sending a response.
        // The client must finish on its configured absolute I/O deadline.
        let _ = release_rx.recv_timeout(std::time::Duration::from_secs(5));
        unsafe {
            DisconnectNamedPipe(handle);
            CloseHandle(handle);
        }
    });
    ready_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("pipe server startup timed out")
        .unwrap_or_else(|error| panic!("CreateNamedPipeW failed: {error}"));

    let mut provider: *mut OzmaWindowsPipeProvider = ptr::null_mut();
    let create_status = unsafe {
        ozma_windows_pipe_provider_create(path.as_ptr(), path.len(), TIMEOUT_MS, &mut provider)
    };
    if create_status != OzmaStatus::Ok {
        let _ = release_tx.send(());
        server.join().unwrap();
        panic!("pipe provider creation failed: {create_status:?}");
    }
    let descriptor = unsafe { ozma_windows_pipe_provider_descriptor(provider) };
    let mut client: *mut OzmaClient = ptr::null_mut();
    let client_status = unsafe { ozma_client_create(descriptor, &mut client) };
    if client_status != OzmaStatus::Ok {
        unsafe { ozma_windows_pipe_provider_destroy(provider) };
        let _ = release_tx.send(());
        server.join().unwrap();
        panic!("client creation failed: {client_status:?}");
    }

    let started = std::time::Instant::now();
    let request = br#"{"key":"theme"}"#;
    let mut response = ptr::null_mut();
    let status = unsafe {
        ozma_client_exchange_json(client, 5, request.as_ptr(), request.len(), &mut response)
    };
    let elapsed = started.elapsed();
    let response_is_null = response.is_null();
    if !response.is_null() {
        unsafe { ozma_buffer_destroy(response) };
    }
    unsafe {
        ozma_client_destroy(client);
        ozma_windows_pipe_provider_destroy(provider);
    }
    release_tx.send(()).unwrap();
    server.join().unwrap();

    assert_eq!(status, OzmaStatus::Unavailable);
    assert!(
        response_is_null,
        "timeout must not return a response buffer"
    );
    assert!(
        elapsed >= std::time::Duration::from_millis(125),
        "stalled response returned too early: {elapsed:?}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "stalled response exceeded its bounded deadline: {elapsed:?}"
    );
}

#[test]
fn provider_constructor_rejects_invalid_pipe_configuration_and_clears_output() {
    let mut provider = ptr::dangling_mut::<OzmaWindowsPipeProvider>();
    let valid_path = br"\\.\pipe\ozma-broker";
    let nul_path = [br"\\.\pipe\bad".as_slice(), &[0], b"name"].concat();
    let invalid_paths: [&[u8]; 3] = [b"", b"ozma-broker", &nul_path];

    for path in invalid_paths {
        assert_eq!(
            unsafe {
                ozma_windows_pipe_provider_create(path.as_ptr(), path.len(), 2_000, &mut provider)
            },
            OzmaStatus::InvalidArgument
        );
        assert!(
            provider.is_null(),
            "invalid path must not return a provider"
        );
    }

    for timeout in [0, 30_001] {
        assert_eq!(
            unsafe {
                ozma_windows_pipe_provider_create(
                    valid_path.as_ptr(),
                    valid_path.len(),
                    timeout,
                    &mut provider,
                )
            },
            OzmaStatus::InvalidArgument
        );
        assert!(
            provider.is_null(),
            "invalid timeout must not return a provider"
        );
    }

    assert_eq!(
        unsafe {
            ozma_windows_pipe_provider_create(
                valid_path.as_ptr(),
                valid_path.len(),
                2_000,
                ptr::null_mut(),
            )
        },
        OzmaStatus::InvalidArgument
    );
}
