//! Development app that verifies broker health, private settings and OzmaFS in QEMU.
//! It uses the app's real unprivileged Unix-socket identity, then stays alive
//! only after the authorized settings roundtrip succeeds.
#[cfg(not(feature = "qemu-smoke"))]
compile_error!("qemu-runtime-app-broker-e2e requires the qemu-smoke feature");

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::process;
use std::thread;
use std::time::Duration;

const SOCKET: &str = "/run/ozma/broker.sock";
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

fn main() {
    let participant = std::env::args().nth(1).as_deref() == Some("participant");
    let result = if participant {
        run_participant()
    } else {
        run()
    };
    if let Err(error) = result {
        let _ = std::fs::write("/tmp/ozmafs-broker-e2e-failed", error.to_string());
        eprintln!("ozma-app-e2e: broker operation failed: {error}");
        process::exit(1);
    }
    if participant {
        println!("ozma-app-e2e: FS7 participant joined, observed proposal, verified nonpublication and revocation");
    } else {
        println!("ozma-app-e2e: settings, OzmaFS, FS7 collaboration and denial checks passed");
    }
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}

fn run() -> io::Result<()> {
    let health = exchange("app-health", "health", Value::Null).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("app health broker exchange failed: {error}"),
        )
    })?;
    if health.get("status").and_then(Value::as_str) != Some("ok") {
        return Err(invalid("unexpected app health response"));
    }

    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let status_mapping_ready = args.first().map(String::as_str) == Some("status-mapping-ready");
    let status_negative_case = if args.first().map(String::as_str) == Some("status-negative") {
        let case = args
            .get(1)
            .map(String::as_str)
            .ok_or_else(|| invalid("status-negative mode requires a case"))?;
        if !matches!(
            case,
            "wrong-pin"
                | "wrong-identity"
                | "unauthorized-subscription"
                | "unavailable-kernel"
                | "mapping-no-common-profile"
                | "revoked-pin"
                | "stale-policy"
                | "unauthorized-profile"
        ) {
            return Err(invalid("unsupported status-negative case"));
        }
        Some(case)
    } else {
        None
    };
    if status_mapping_ready {
        exercise_mapping_ready_before_status()?;
    }
    if status_negative_case == Some("mapping-no-common-profile") {
        exercise_mapping_mismatch_before_status()?;
    }
    let profile = if status_negative_case == Some("unauthorized-profile") {
        "org.ozma.indicators/unauthorized"
    } else {
        "org.ozma.indicators/1"
    };
    let status_response = exchange_envelope(
        "app-status-read",
        "status_read",
        json!({"profile": profile}),
    )
    .map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("app StatusRead broker exchange failed: {error}"),
        )
    })?;
    let forced_kernel = std::path::Path::new("/etc/ozma/forced-kernel-status.json").exists();
    if let Some(case) = status_negative_case {
        if !forced_kernel {
            return Err(invalid("negative status case requires forced-kernel mode"));
        }
        let expected_fault = if matches!(
            case,
            "unauthorized-profile"
                | "unauthorized-subscription"
                | "wrong-identity"
                | "mapping-no-common-profile"
        ) {
            "denied"
        } else {
            "backend_unavailable"
        };
        validate_status_denial(&status_response, "app-status-read", expected_fault)?;
        let evidence = format!(
            "case={case} fault={expected_fault} payload=none requested_profile={profile}\n"
        );
        std::fs::write("/tmp/ozmaos-2b-app-status-denied", evidence)?;
        println!("ozmaos-2b-app-status-denied case={case} fault={expected_fault} payload=none requested_profile={profile}");
        return run_after_status();
    }
    let status = response_ok(status_response, "status_read", "app-status-read")?;
    let expected_generation = if forced_kernel { 7 } else { 4 };
    let expected_sequence = if forced_kernel { 19 } else { 9 };
    if status.get("profile").and_then(Value::as_str) != Some("org.ozma.indicators/1")
        || status.get("generation").and_then(Value::as_u64) != Some(expected_generation)
        || status.get("sequence").and_then(Value::as_u64) != Some(expected_sequence)
        || status
            .get("captured_at_ms")
            .and_then(Value::as_u64)
            .is_none()
        || status
            .get("flags")
            .and_then(|flags| flags.get("online"))
            .and_then(Value::as_bool)
            != Some(true)
        || status
            .get("flags")
            .and_then(|flags| flags.get("muted"))
            .and_then(Value::as_bool)
            != Some(false)
        || status
            .get("flags")
            .and_then(|flags| flags.get("charging"))
            .and_then(Value::as_bool)
            != Some(true)
    {
        return Err(invalid(
            "status profile read did not return the expected configured snapshot",
        ));
    }
    if forced_kernel {
        if status_mapping_ready {
            const DESCRIPTOR: &[u8] =
                include_bytes!("../../../../sdk/c-abi/contracts/status-mapping-descriptor-v1.json");
            let descriptor_digest = Sha256::digest(DESCRIPTOR);
            std::fs::write(
                "/tmp/ozmaos-2b-mapping-ready",
                format!(
                    "mapping=READY descriptor_sha256={} records=OFFER,SELECT,CONFIRM,READY ready=true synthetic_responder=true status_read=delivered carrier_negotiation=none\nozmaos-2b-mapping-protocol descriptor_sha256={} records=OFFER,SELECT,CONFIRM,READY ready=true synthetic_responder=true\nozmaos-2b-mapping-ready synthetic_responder=READY status_read=delivered carrier_negotiation=none\n",
                    hex(&descriptor_digest),
                    hex(&descriptor_digest),
                ),
            )?;
        }
        let evidence = format!(
            "profile=org.ozma.indicators/1 generation={expected_generation} sequence={expected_sequence}\n"
        );
        std::fs::write("/tmp/ozmaos-2b-app-status-delivered", evidence)?;
        println!("ozmaos-2b-app-status-delivered profile=org.ozma.indicators/1 generation={expected_generation} sequence={expected_sequence}");
    }
    wait_for_file("/tmp/ozmafs-status-peer-denied", 10)?;

    run_after_status()
}

fn exercise_mapping_ready_before_status() -> io::Result<()> {
    const DESCRIPTOR: &[u8] =
        include_bytes!("../../../../sdk/c-abi/contracts/status-mapping-descriptor-v1.json");
    let expected_digest = Sha256::digest(DESCRIPTOR);
    let offer = exchange_envelope(
        "app-mapping-bootstrap-offer",
        "mapping_bootstrap",
        json!({"record": null}),
    )?;
    let offered = offer
        .get("result")
        .and_then(Value::as_object)
        .and_then(|value| value.get("Ok"))
        .ok_or_else(|| invalid("MappingBootstrap did not return its OFFER"))?;
    let bytes: Vec<u8> = serde_json::from_value(
        offered
            .get("record")
            .cloned()
            .ok_or_else(|| invalid("MappingBootstrap OFFER omitted its record"))?,
    )
    .map_err(|_| invalid("MappingBootstrap OFFER record was malformed"))?;
    if offered.get("ready") != Some(&Value::Bool(false))
        || bytes.len() != 41
        || bytes.get(..8) != Some(&[b'O', b'Z', b'M', b'B', 1, 1, 0, 33])
        || bytes.get(8) != Some(&1)
        || bytes.get(9..) != Some(expected_digest.as_slice())
    {
        return Err(invalid(
            "MappingBootstrap OFFER did not bind the pinned SDK descriptor",
        ));
    }
    let select = exchange_envelope(
        "app-mapping-bootstrap-select",
        "mapping_bootstrap",
        json!({"record": [79, 90, 77, 66, 1, 2, 0, 1, 0]}),
    )?;
    let confirmed = select
        .get("result")
        .and_then(Value::as_object)
        .and_then(|value| value.get("Ok"))
        .ok_or_else(|| invalid("MappingBootstrap SELECT did not return CONFIRM"))?;
    let confirm: Vec<u8> = serde_json::from_value(
        confirmed
            .get("record")
            .cloned()
            .ok_or_else(|| invalid("MappingBootstrap CONFIRM omitted its record"))?,
    )
    .map_err(|_| invalid("MappingBootstrap CONFIRM record was malformed"))?;
    if confirmed.get("ready") != Some(&Value::Bool(false))
        || confirm != [79, 90, 77, 66, 1, 3, 0, 1, 0]
    {
        return Err(invalid(
            "MappingBootstrap did not return CONFIRM with READY closed",
        ));
    }
    let ready = exchange_envelope(
        "app-mapping-bootstrap-ready",
        "mapping_bootstrap",
        json!({"record": [79, 90, 77, 66, 1, 4, 0, 1, 0]}),
    )?;
    let activated = ready
        .get("result")
        .and_then(Value::as_object)
        .and_then(|value| value.get("Ok"))
        .ok_or_else(|| invalid("MappingBootstrap READY was rejected"))?;
    let response: Vec<u8> = serde_json::from_value(
        activated
            .get("record")
            .cloned()
            .ok_or_else(|| invalid("MappingBootstrap READY response omitted its record"))?,
    )
    .map_err(|_| invalid("MappingBootstrap READY response was malformed"))?;
    if activated.get("ready") != Some(&Value::Bool(true)) || !response.is_empty() {
        return Err(invalid(
            "MappingBootstrap READY did not activate an empty payload record",
        ));
    }
    println!("ozmaos-2b-mapping-protocol descriptor_sha256={} records=OFFER,SELECT,CONFIRM,READY ready=true synthetic_responder=true", hex(&expected_digest));
    std::fs::write(
        "/tmp/ozmaos-2b-mapping-ready",
        format!(
            "mapping=READY descriptor_sha256={} records=OFFER,SELECT,CONFIRM,READY ready=true synthetic_responder=true status_read=pending carrier_negotiation=none\nozmaos-2b-mapping-protocol descriptor_sha256={} records=OFFER,SELECT,CONFIRM,READY ready=true synthetic_responder=true\nozmaos-2b-mapping-ready synthetic_responder=READY status_read=pending carrier_negotiation=none\n",
            hex(&expected_digest),
            hex(&expected_digest),
        ),
    )?;
    println!(
        "ozmaos-2b-mapping-ready synthetic_responder=READY status_read=pending carrier_negotiation=none"
    );
    Ok(())
}

fn exercise_mapping_mismatch_before_status() -> io::Result<()> {
    const DESCRIPTOR: &[u8] =
        include_bytes!("../../../../sdk/c-abi/contracts/status-mapping-descriptor-v1.json");
    let offer = exchange_envelope(
        "app-mapping-bootstrap-offer",
        "mapping_bootstrap",
        json!({"record": null}),
    )?;
    let result = offer
        .get("result")
        .and_then(Value::as_object)
        .and_then(|value| value.get("Ok"))
        .ok_or_else(|| invalid("MappingBootstrap did not return its OFFER"))?;
    if result.get("ready") != Some(&Value::Bool(false)) {
        return Err(invalid("MappingBootstrap OFFER incorrectly opened READY"));
    }
    let record: Vec<u8> = serde_json::from_value(
        result
            .get("record")
            .cloned()
            .ok_or_else(|| invalid("MappingBootstrap OFFER omitted its record"))?,
    )
    .map_err(|_| invalid("MappingBootstrap OFFER record was malformed"))?;
    let expected_digest = Sha256::digest(DESCRIPTOR);
    if record.len() != 41
        || record.get(..8) != Some(&[b'O', b'Z', b'M', b'B', 1, 1, 0, 33])
        || record.get(8) != Some(&1)
        || record.get(9..) != Some(expected_digest.as_slice())
    {
        return Err(invalid(
            "MappingBootstrap did not offer the exact checked-in SDK descriptor",
        ));
    }

    // SDK mapping-bootstrap-v1 ERROR/NO_COMMON_PROFILE record: the peer has
    // no common descriptor and cannot advance to SELECT/CONFIRM/READY.
    let mismatch = exchange_envelope(
        "app-mapping-bootstrap-mismatch",
        "mapping_bootstrap",
        json!({"record": [79, 90, 77, 66, 1, 5, 0, 0]}),
    )?;
    if mismatch
        .get("result")
        .and_then(|result| result.get("Err"))
        .and_then(Value::as_str)
        != Some("invalid_request")
    {
        return Err(invalid(
            "MappingBootstrap profile mismatch did not fail before READY",
        ));
    }
    println!(
        "ozmaos-2b-mapping-no-common-profile descriptor_sha256={} peer_response=NO_COMMON_PROFILE ready=false payload=none",
        hex(&expected_digest)
    );
    std::fs::write(
        "/tmp/ozmaos-2b-mapping-no-common-profile",
        format!(
            "descriptor_sha256={} peer_response=NO_COMMON_PROFILE ready=false payload=none\n",
            hex(&expected_digest)
        ),
    )?;
    Ok(())
}

fn run_after_status() -> io::Result<()> {
    let put_pending = exchange(
        "app-settings-put-pending",
        "settings_put",
        json!({
            "key": "broker-roundtrip",
            "value": "broker-e2e-pending",
            "expected_revision": 0
        }),
    )?;
    if put_pending.get("revision").and_then(Value::as_u64) != Some(1) {
        return Err(invalid("unexpected first settings revision"));
    }

    let setting = exchange(
        "app-settings-get",
        "settings_get",
        json!({"key": "broker-roundtrip"}),
    )?;
    if setting.get("revision").and_then(Value::as_u64) != Some(1)
        || setting.get("value").and_then(Value::as_str) != Some("broker-e2e-pending")
    {
        return Err(invalid("settings read did not return the committed value"));
    }

    // The root-side smoke monitor watches for this second committed value.
    // It can appear only after this unprivileged process verified the read.
    let put_passed = exchange(
        "app-settings-put-passed",
        "settings_put",
        json!({
            "key": "broker-roundtrip",
            "value": "broker-e2e-passed",
            "expected_revision": 1
        }),
    )?;
    if put_passed.get("revision").and_then(Value::as_u64) != Some(2) {
        return Err(invalid("unexpected verified settings revision"));
    }

    let item = "qemu-broker-e2e-item";
    let indexed_item = "qemu-broker-e2e-item-two";
    let payload = json!({"item": item, "bytes": [111,122,109,97,102,115,45,101,50,101], "expected_revision": 0});
    let first = exchange("app-ozmafs-put", "ozma_fs_put", payload.clone())?;
    if first.get("revision").and_then(Value::as_u64) != Some(1)
        || first.get("outcome").and_then(Value::as_str) != Some("committed")
    {
        return Err(invalid("unexpected OzmaFS put receipt"));
    }
    let replay = exchange("app-ozmafs-put", "ozma_fs_put", payload)?;
    if replay != first {
        return Err(invalid("OzmaFS CAS replay changed receipt"));
    }
    let got = exchange(
        "app-ozmafs-get",
        "ozma_fs_get",
        json!({"item": item, "revision": null}),
    )?;
    if got.get("revision").and_then(Value::as_u64) != Some(1)
        || got.get("bytes") != Some(&json!([111, 122, 109, 97, 102, 115, 45, 101, 50, 101]))
    {
        return Err(invalid("OzmaFS read did not return committed bytes"));
    }
    let warm = exchange(
        "app-ozmafs-residency-warm",
        "ozma_fs_warm",
        json!({
            "items": [{"item": item, "revision": 1}],
            "ttl_ms": 5000,
            "request_byte_limit": 1024
        }),
    )?;
    if warm
        .get("results")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
        .and_then(|item| item.get("ready"))
        .and_then(Value::as_bool)
        != Some(true)
        || warm.get("ready_bytes").and_then(Value::as_u64) != Some(10)
    {
        return Err(invalid(
            "residency warm did not report the committed item ready",
        ));
    }
    let residency_token = warm
        .get("token")
        .cloned()
        .ok_or_else(|| invalid("residency warm omitted its lease token"))?;
    let initial_residency_deadline = warm
        .get("expires_at_ms")
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid("residency warm omitted its lease deadline"))?;
    let residency_renew = exchange(
        "app-ozmafs-residency-renew",
        "ozma_fs_residency_renew",
        json!({"token": residency_token.clone(), "ttl_ms": 20000}),
    )?;
    let renewed_residency_deadline = residency_renew
        .get("deadline_ms")
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid("residency renewal omitted its deadline"))?;
    if renewed_residency_deadline <= initial_residency_deadline {
        return Err(invalid(
            "residency renewal did not extend the lease deadline",
        ));
    }
    let resident = exchange(
        "app-ozmafs-residency-read",
        "ozma_fs_residency_read",
        json!({"token": residency_token.clone(), "item": item}),
    )?;
    if resident.get("revision").and_then(Value::as_u64) != Some(1)
        || resident.get("bytes") != got.get("bytes")
        || resident.get("digest") != got.get("digest")
    {
        return Err(invalid(
            "renewed residency read did not return the verified committed item",
        ));
    }
    let expiring_warm = exchange(
        "app-ozmafs-residency-warm-expiring",
        "ozma_fs_warm",
        json!({
            "items": [{"item": item, "revision": 1}],
            "ttl_ms": 25,
            "request_byte_limit": 1024
        }),
    )?;
    let expiring_token = expiring_warm
        .get("token")
        .cloned()
        .ok_or_else(|| invalid("short residency warm omitted its lease token"))?;
    if expiring_warm
        .get("results")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
        .and_then(|item| item.get("ready"))
        .and_then(Value::as_bool)
        != Some(true)
        || expiring_warm.get("ready_bytes").and_then(Value::as_u64) != Some(10)
    {
        return Err(invalid(
            "short residency warm did not report the committed item ready",
        ));
    }
    thread::sleep(Duration::from_millis(100));
    expect_rejected(
        "app-ozmafs-residency-read-after-expiry",
        "ozma_fs_residency_read",
        json!({"token": expiring_token, "item": item}),
        "denied",
    )?;
    let source_after_expiry = exchange(
        "app-ozmafs-get-after-residency-expiry",
        "ozma_fs_get",
        json!({"item": item, "revision": null}),
    )?;
    if source_after_expiry != got
        || source_after_expiry.get("revision").and_then(Value::as_u64) != Some(1)
        || source_after_expiry.get("bytes") != got.get("bytes")
        || source_after_expiry.get("digest") != got.get("digest")
    {
        return Err(invalid(
            "residency expiry changed the authoritative OzmaFS item",
        ));
    }
    expect_rejected(
        "app-ozmafs-residency-release-without-grant",
        "ozma_fs_residency_release",
        json!({"token": residency_token}),
        "denied",
    )?;

    // The guest log provider is active only through an explicit root-owned
    // configuration file. Append retries use the same broker request ID.
    let log_payload = br#"{"event":"qemu-smoke","ok":true}"#;
    let log_payload_json = Value::Array(log_payload.iter().copied().map(Value::from).collect());
    let log_append_request = json!({"stream":"guest-smoke","payload":log_payload_json});
    let log_append = exchange(
        "app-ozma-log-append-fixed",
        "ozma_log_append",
        log_append_request.clone(),
    )?;
    if log_append.get("sequence").and_then(Value::as_u64) != Some(1)
        || log_append.get("replayed").and_then(Value::as_bool) != Some(false)
    {
        return Err(invalid("unexpected local log append receipt"));
    }
    let log_replay = exchange(
        "app-ozma-log-append-fixed",
        "ozma_log_append",
        log_append_request,
    )?;
    if log_replay.get("sequence").and_then(Value::as_u64) != Some(1)
        || log_replay.get("replayed").and_then(Value::as_bool) != Some(true)
    {
        return Err(invalid("local log append did not replay its receipt"));
    }
    expect_rejected(
        "app-ozma-log-append-fixed",
        "ozma_log_append",
        json!({"stream":"guest-smoke","payload":[98,97,100]}),
        "conflict",
    )?;
    let log_tail = exchange(
        "app-ozma-log-tail",
        "ozma_log_tail",
        json!({"stream":"guest-smoke","after_sequence":0,"limit":8}),
    )?;
    let log_entries = log_tail
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("local log tail omitted entries"))?;
    if log_entries.len() != 1
        || log_entries[0].get("sequence").and_then(Value::as_u64) != Some(1)
        || log_entries[0].get("payload") != Some(&log_payload_json)
    {
        return Err(invalid("local log tail did not return the appended event"));
    }
    let log_export = exchange(
        "app-ozma-log-export",
        "ozma_log_export",
        json!({"stream":"guest-smoke","after_sequence":0,"limit":8}),
    )?;
    let exported_bytes = log_export
        .get("ndjson")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("local log export omitted NDJSON bytes"))?
        .iter()
        .map(|byte| byte.as_u64().and_then(|value| u8::try_from(value).ok()))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| invalid("local log export contained an invalid byte"))?;
    let exported_digest = hex(&Sha256::digest(&exported_bytes));
    if log_export.get("records").and_then(Value::as_u64) != Some(1)
        || log_export.get("sha256").and_then(Value::as_str) != Some(exported_digest.as_str())
        || exported_bytes.last() != Some(&b'\n')
    {
        return Err(invalid("local log export digest or record count mismatch"));
    }

    let second_put = exchange(
        "app-ozmafs-put-indexed-item",
        "ozma_fs_put",
        json!({"item": indexed_item, "bytes": [105, 110, 100, 101, 120], "expected_revision": 0}),
    )?;
    if second_put.get("outcome").and_then(Value::as_str) != Some("committed") {
        return Err(invalid("second index fixture was not committed"));
    }

    let opened = exchange(
        "app-ozmafs-open",
        "ozma_fs_open",
        json!({"item": item, "mode": "pinned", "ttl_ms": 5000}),
    )?;
    let token = opened
        .get("token")
        .cloned()
        .ok_or_else(|| invalid("open response omitted lease token"))?;
    if opened.get("bytes") != got.get("bytes") {
        return Err(invalid("open did not return the current item bytes"));
    }
    let lease_read = exchange(
        "app-ozmafs-lease-read",
        "ozma_fs_read",
        json!({"token": token.clone()}),
    )?;
    if lease_read.get("bytes") != got.get("bytes") {
        return Err(invalid("lease read did not return pinned bytes"));
    }
    let renewed = exchange(
        "app-ozmafs-renew",
        "ozma_fs_renew",
        json!({"token": token.clone(), "ttl_ms": 5000}),
    )?;
    if renewed.get("deadline_ms").and_then(Value::as_u64).is_none() {
        return Err(invalid("lease renewal omitted deadline"));
    }
    let released = exchange(
        "app-ozmafs-release",
        "ozma_fs_release",
        json!({"token": token.clone()}),
    )?;
    if released.get("released").and_then(Value::as_bool) != Some(true) {
        return Err(invalid("lease release was not acknowledged"));
    }
    expect_rejected(
        "app-ozmafs-stale-read",
        "ozma_fs_read",
        json!({"token": token}),
        "not_found",
    )?;

    let expiring = exchange(
        "app-ozmafs-open-expiring",
        "ozma_fs_open",
        json!({"item": item, "mode": "pinned", "ttl_ms": 1}),
    )?;
    let expiring_token = expiring
        .get("token")
        .cloned()
        .ok_or_else(|| invalid("expiring open omitted token"))?;
    thread::sleep(Duration::from_millis(10));
    expect_rejected(
        "app-ozmafs-expired-read",
        "ozma_fs_read",
        json!({"token": expiring_token}),
        "not_found",
    )?;

    let snapshot = exchange(
        "app-ozmafs-snapshot",
        "ozma_fs_snapshot",
        json!({"cursor": null, "limit": 128}),
    )?;
    let entries = snapshot
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("snapshot response omitted entries"))?;
    if !entries.iter().any(|entry| {
        entry.get("item").and_then(Value::as_str) == Some(item)
            && entry.get("revision").and_then(Value::as_u64) == Some(1)
    }) {
        return Err(invalid("owner snapshot omitted the app's committed item"));
    }
    let sequence = snapshot
        .get("sequence")
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid("snapshot response omitted sequence"))?;
    expect_rejected(
        "app-ozmafs-cross-owner-cursor",
        "ozma_fs_snapshot",
        json!({
            "cursor": {"owner": "owner-foreign", "sequence": sequence, "after_item": item},
            "limit": 128
        }),
        "invalid_request",
    )?;
    let feed = exchange(
        "app-ozmafs-committed-feed",
        "ozma_fs_committed_feed",
        json!({"after_sequence": 0, "limit": 128}),
    )?;
    let changes = feed
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("committed-feed response omitted entries"))?;
    if !changes.iter().any(|entry| {
        entry.get("item").and_then(Value::as_str) == Some(item)
            && entry.get("revision").and_then(Value::as_u64) == Some(1)
    }) {
        return Err(invalid("owner committed feed omitted the app's item"));
    }

    let index = exchange(
        "app-ozmafs-index-prefix",
        "ozma_fs_index_query",
        json!({"prefix": "qemu-broker-e2e-", "cursor": null, "limit": 1}),
    )?;
    if index.get("coverage_complete").and_then(Value::as_bool) != Some(true)
        || index.get("current_at_check").and_then(Value::as_bool) != Some(true)
    {
        return Err(invalid("owner index was incomplete or stale at check"));
    }
    let watermark = index
        .get("watermark")
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid("index response omitted watermark"))?;
    let index_entries = index
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("index response omitted entries"))?;
    if watermark < 2
        || index_entries.len() != 1
        || index_entries[0].get("item").and_then(Value::as_str) != Some(item)
    {
        return Err(invalid(
            "prefix index returned unexpected first page or watermark",
        ));
    }
    let cursor = index
        .get("next")
        .filter(|cursor| !cursor.is_null())
        .cloned()
        .ok_or_else(|| invalid("prefix index did not return a continuation cursor"))?;
    let after_index_write = exchange(
        "app-ozmafs-put-after-index",
        "ozma_fs_put",
        json!({
            "item": "qemu-broker-e2e-item-three",
            "bytes": [115, 116, 97, 108, 101],
            "expected_revision": 0
        }),
    )?;
    if after_index_write.get("outcome").and_then(Value::as_str) != Some("committed") {
        return Err(invalid("intervening index update was not committed"));
    }
    expect_rejected(
        "app-ozmafs-index-stale-cursor",
        "ozma_fs_index_query",
        json!({"prefix": "qemu-broker-e2e-", "cursor": cursor, "limit": 1}),
        "invalid_request",
    )?;

    let following_item = "qemu-broker-e2e-following";
    let initial = exchange(
        "app-ozmafs-following-initial",
        "ozma_fs_put",
        json!({"item": following_item, "bytes": [98, 97, 115, 101], "expected_revision": 0}),
    )?;
    let mut current_revision = initial
        .get("revision")
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid("initial following-item write omitted revision"))?;
    let following_open = exchange(
        "app-ozmafs-following-open",
        "ozma_fs_open",
        json!({"item": following_item, "mode": "following", "ttl_ms": 300000}),
    )?;
    let following_token = following_open
        .get("token")
        .cloned()
        .ok_or_else(|| invalid("following open omitted lease token"))?;

    let first_revision = exchange(
        "app-ozmafs-following-write-one",
        "ozma_fs_put",
        json!({"item": following_item, "bytes": [111, 110, 101], "expected_revision": current_revision}),
    )?;
    current_revision = first_revision
        .get("revision")
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid("first following write omitted revision"))?;
    let fixed_observe_id = "app-ozmafs-following-observe-fixed";
    let fixed_observe_payload = json!({"token": following_token.clone(), "limit": 1});
    let first_batch = exchange(
        fixed_observe_id,
        "ozma_fs_observe",
        fixed_observe_payload.clone(),
    )?;
    let first_changes = first_batch
        .get("changes")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("first observe omitted changes"))?;
    if first_changes.len() != 1
        || first_changes[0].get("revision").and_then(Value::as_u64) != Some(current_revision)
    {
        return Err(invalid(
            "first observe did not return the first committed revision",
        ));
    }
    if exchange(
        fixed_observe_id,
        "ozma_fs_observe",
        fixed_observe_payload.clone(),
    )? != first_batch
    {
        return Err(invalid(
            "observe request replay did not return its original batch",
        ));
    }
    expect_rejected(
        fixed_observe_id,
        "ozma_fs_observe",
        json!({"token": following_token.clone(), "limit": 2}),
        "conflict",
    )?;

    let first_read = exchange(
        "app-ozmafs-following-read-first",
        "ozma_fs_read",
        json!({"token": following_token.clone()}),
    )?;
    if first_read.get("revision").and_then(Value::as_u64) != Some(current_revision)
        || first_read.get("bytes") != Some(&json!([111, 110, 101]))
    {
        return Err(invalid(
            "following read did not stay at the first observed revision",
        ));
    }

    let second_revision = exchange(
        "app-ozmafs-following-write-two",
        "ozma_fs_put",
        json!({"item": following_item, "bytes": [116, 119, 111], "expected_revision": current_revision}),
    )?;
    current_revision = second_revision
        .get("revision")
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid("second following write omitted revision"))?;
    if exchange(fixed_observe_id, "ozma_fs_observe", fixed_observe_payload)? != first_batch {
        return Err(invalid("observe replay changed after a later commit"));
    }
    let second_batch = exchange(
        "app-ozmafs-following-observe-second",
        "ozma_fs_observe",
        json!({"token": following_token.clone(), "limit": 1}),
    )?;
    if second_batch
        .get("changes")
        .and_then(Value::as_array)
        .and_then(|changes| changes.first())
        .and_then(|change| change.get("revision"))
        .and_then(Value::as_u64)
        != Some(current_revision)
    {
        return Err(invalid(
            "new observe request did not return the second revision",
        ));
    }
    let second_read = exchange(
        "app-ozmafs-following-read-second",
        "ozma_fs_read",
        json!({"token": following_token}),
    )?;
    if second_read.get("revision").and_then(Value::as_u64) != Some(current_revision)
        || second_read.get("bytes") != Some(&json!([116, 119, 111]))
    {
        return Err(invalid(
            "following read did not advance to the second observed revision",
        ));
    }
    if exchange("app-unauthorized-workload", "workload_submit", json!({})).is_ok() {
        return Err(invalid("ungranted broker operation was accepted"));
    }
    let session = exchange(
        "app-fs7-open",
        "ozma_fs_session_open",
        json!({"item": item, "coordination": "direct", "ttl_ms": 30000}),
    )?;
    let session_token = session
        .get("token")
        .cloned()
        .ok_or_else(|| invalid("FS7 open omitted its token"))?;
    let initial_revision = session
        .get("descriptor")
        .and_then(|value| value.get("initial_revision"))
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid("FS7 descriptor omitted initial revision"))?;
    if initial_revision != 1 {
        return Err(invalid(
            "FS7 descriptor did not pin the initial item revision",
        ));
    }
    // This guest-only bearer handoff gives the second signed app a distinct
    // broker identity for join. It is test IPC, not a production invitation
    // distribution mechanism.
    use std::os::unix::fs::OpenOptionsExt;
    let mut token_file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o644)
        .open("/tmp/ozmafs-fs7-token")?;
    serde_json::to_writer(&mut token_file, &session_token)
        .map_err(|_| invalid("could not encode FS7 token"))?;
    token_file.flush()?;
    wait_for_file("/tmp/ozmafs-fs7-participant-ready", 15)?;
    let batch = exchange(
        "app-fs7-host-observe",
        "ozma_fs_session_observe_payloads",
        json!({"token": session_token, "after_sequence": 0, "limit": 16}),
    )?;
    let events = batch
        .get("events")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("FS7 host observe omitted events"))?;
    if !events.iter().any(|event| {
        event
            .get("kind")
            .and_then(|kind| kind.get("kind"))
            .and_then(Value::as_str)
            == Some("edit_accepted")
            && event
                .get("kind")
                .and_then(|kind| kind.get("edit"))
                .and_then(|edit| edit.get("session_only"))
                .and_then(Value::as_bool)
                == Some(true)
            && event
                .get("kind")
                .and_then(|kind| kind.get("edit"))
                .and_then(|edit| edit.get("payload_hex"))
                .and_then(Value::as_str)
                == Some("70726f706f73616c")
    }) {
        return Err(invalid("FS7 host did not observe a session-only proposal"));
    }
    let revoked = exchange(
        "app-fs7-revoke",
        "ozma_fs_session_revoke",
        json!({"token": session_token, "participant": "org.ozmaos.qemu-broker-e2e.peer"}),
    )?;
    if revoked.get("revoked").and_then(Value::as_bool) != Some(true) {
        return Err(invalid("FS7 host did not revoke participant"));
    }
    std::fs::write("/tmp/ozmafs-fs7-revoked", b"revoked")?;
    wait_for_file("/tmp/ozmafs-fs7-participant-cleaned", 10)?;
    let closed = exchange(
        "app-fs7-close",
        "ozma_fs_session_close",
        json!({"token": session_token}),
    )?;
    if closed.get("closed").and_then(Value::as_bool) != Some(true) {
        return Err(invalid("FS7 host did not close session"));
    }
    std::fs::write("/tmp/ozmafs-broker-e2e-passed", b"passed")?;
    Ok(())
}

fn run_participant() -> io::Result<()> {
    expect_rejected(
        "peer-status-without-capability",
        "status_read",
        json!({"profile": "org.ozma.indicators/1"}),
        "denied",
    )?;
    std::fs::write("/tmp/ozmafs-status-peer-denied", b"denied")?;
    wait_for_file("/tmp/ozmafs-fs7-token", 20)?;
    let token: Value = serde_json::from_slice(&std::fs::read("/tmp/ozmafs-fs7-token")?)
        .map_err(|_| invalid("could not decode FS7 handoff token"))?;
    let joined = exchange(
        "app-fs7-join",
        "ozma_fs_session_join",
        json!({"token": token.clone(), "role": "editor"}),
    )?;
    if joined.get("initial_revision").and_then(Value::as_u64) != Some(1) {
        return Err(invalid(
            "FS7 participant joined a different initial revision",
        ));
    }
    let proposal = exchange(
        "app-fs7-propose",
        "ozma_fs_session_propose",
        json!({"token": token.clone(), "bytes": [112, 114, 111, 112, 111, 115, 97, 108]}),
    )?;
    if proposal.get("session_only").and_then(Value::as_bool) != Some(true)
        || proposal.get("bytes").and_then(Value::as_u64) != Some(8)
    {
        return Err(invalid("FS7 proposal was not a session-only receipt"));
    }
    let observed = exchange(
        "app-fs7-peer-observe",
        "ozma_fs_session_observe_payloads",
        json!({"token": token.clone(), "after_sequence": 0, "limit": 16}),
    )?;
    if !observed
        .get("events")
        .and_then(Value::as_array)
        .is_some_and(|events| {
            events.iter().any(|event| {
                event
                    .get("kind")
                    .and_then(|kind| kind.get("kind"))
                    .and_then(Value::as_str)
                    == Some("edit_accepted")
                    && event
                        .get("kind")
                        .and_then(|kind| kind.get("edit"))
                        .and_then(|edit| edit.get("session_only"))
                        .and_then(Value::as_bool)
                        == Some(true)
                    && event
                        .get("kind")
                        .and_then(|kind| kind.get("edit"))
                        .and_then(|edit| edit.get("payload_hex"))
                        .and_then(Value::as_str)
                        == Some("70726f706f73616c")
            })
        })
    {
        return Err(invalid("FS7 participant did not observe its proposal"));
    }
    let item = exchange(
        "app-fs7-check-nonpublication",
        "ozma_fs_get",
        json!({"item": "qemu-broker-e2e-item", "revision": null}),
    )?;
    if item.get("revision").and_then(Value::as_u64) != Some(1)
        || item.get("bytes") != Some(&json!([111, 122, 109, 97, 102, 115, 45, 101, 50, 101]))
    {
        return Err(invalid(
            "FS7 proposal changed the durable item revision or bytes",
        ));
    }
    std::fs::write("/tmp/ozmafs-fs7-participant-ready", b"ready")?;
    wait_for_file("/tmp/ozmafs-fs7-revoked", 10)?;
    expect_rejected(
        "app-fs7-observe-after-revoke",
        "ozma_fs_session_observe_payloads",
        json!({"token": token, "after_sequence": 0, "limit": 16}),
        "denied",
    )?;
    std::fs::write("/tmp/ozmafs-fs7-participant-cleaned", b"cleaned")?;
    Ok(())
}

fn wait_for_file(path: &str, seconds: u64) -> io::Result<()> {
    for _ in 0..seconds * 10 {
        if std::path::Path::new(path).is_file() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(invalid("timed out waiting for FS7 guest handoff"))
}

fn exchange(request_id: &str, operation: &str, payload: Value) -> io::Result<Value> {
    response_ok(
        exchange_envelope(request_id, operation, payload)?,
        operation,
        request_id,
    )
}

fn exchange_envelope(request_id: &str, operation: &str, payload: Value) -> io::Result<Value> {
    let request = json!({
        "protocol_version": 1,
        "request_id": request_id,
        "operation": operation,
        "payload": payload,
    });
    let bytes = serde_json::to_vec(&request).map_err(|_| invalid("cannot encode request"))?;
    if bytes.is_empty() || bytes.len() > MAX_RESPONSE_BYTES {
        return Err(invalid("request exceeds broker frame limit"));
    }

    let mut stream = connect_with_retry()?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)?;
    stream.flush()?;

    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix)?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length == 0 || length > MAX_RESPONSE_BYTES {
        return Err(invalid("response exceeds broker frame limit"));
    }
    let mut response_bytes = vec![0; length];
    stream.read_exact(&mut response_bytes)?;
    let response: Value = serde_json::from_slice(&response_bytes)
        .map_err(|_| invalid("broker returned invalid JSON"))?;
    if response.get("protocol_version").and_then(Value::as_u64) != Some(1)
        || response.get("request_id").and_then(Value::as_str) != Some(request_id)
    {
        return Err(invalid("broker response binding mismatch"));
    }
    Ok(response)
}

fn response_ok(response: Value, operation: &str, request_id: &str) -> io::Result<Value> {
    match response.get("result") {
        Some(Value::Object(result)) => match result.get("Ok") {
            Some(value) => Ok(value.clone()),
            None => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "broker rejected {operation} request {request_id}: {}",
                    result.get("Err").unwrap_or(&Value::Null)
                ),
            )),
        },
        _ => Err(invalid("broker response has no result")),
    }
}

fn validate_status_denial(
    response: &Value,
    request_id: &str,
    expected_fault: &str,
) -> io::Result<()> {
    if response.get("protocol_version").and_then(Value::as_u64) != Some(1)
        || response.get("request_id").and_then(Value::as_str) != Some(request_id)
    {
        return Err(invalid("status denial response binding mismatch"));
    }
    let result = response
        .get("result")
        .and_then(Value::as_object)
        .ok_or_else(|| invalid("status denial response omitted result envelope"))?;
    if result.len() != 1
        || result.get("Err").and_then(Value::as_str) != Some(expected_fault)
        || response.get("status").is_some()
        || response.get("profile").is_some()
        || response.get("generation").is_some()
        || response.get("sequence").is_some()
        || response.get("flags").is_some()
    {
        return Err(invalid_owned(format!(
            "status denial did not return only typed {expected_fault} with zero payload"
        )));
    }
    Ok(())
}

fn expect_rejected(
    request_id: &str,
    operation: &str,
    payload: Value,
    expected_fault: &str,
) -> io::Result<()> {
    match exchange(request_id, operation, payload) {
        Err(error) if error.to_string().contains(expected_fault) => Ok(()),
        Err(error) => Err(invalid_owned(format!(
            "unexpected {operation} denial: {error}"
        ))),
        Ok(_) => Err(invalid_owned(format!("{operation} unexpectedly succeeded"))),
    }
}

fn connect_with_retry() -> io::Result<UnixStream> {
    let mut last_error = None;
    for _ in 0..80 {
        match UnixStream::connect(SOCKET) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
        thread::sleep(Duration::from_millis(250));
    }
    Err(last_error.unwrap_or_else(|| invalid("broker socket unavailable")))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn invalid_owned(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}
