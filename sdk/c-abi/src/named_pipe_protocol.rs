//! Platform-neutral bounded wire contract used by the Windows named-pipe
//! adapter and its in-memory fake-pipe tests.

use crate::{OzmaStatus, MAX_JSON_BYTES};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io;
use std::time::Instant;

pub(crate) const PROTOCOL_VERSION: u16 = 1;
pub(crate) const MAX_FRAME_BYTES: usize = 64 * 1024;

#[allow(dead_code)]
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Operation {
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
    OzmaLogAppendSequenced,
    OzmaLogHead,
    OzmaFsEntryCreate,
    OzmaFsEntryMove,
}
impl Operation {
    #[allow(dead_code)]
    pub(crate) fn from_code(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::Health),
            2 => Some(Self::WorkloadSubmit),
            3 => Some(Self::WorkloadGet),
            4 => Some(Self::WorkloadStop),
            5 => Some(Self::SettingsGet),
            6 => Some(Self::SettingsPut),
            7 => Some(Self::OzmaFsGet),
            8 => Some(Self::OzmaFsPut),
            9 => Some(Self::OzmaFsOpen),
            10 => Some(Self::OzmaFsRead),
            11 => Some(Self::OzmaFsRenew),
            12 => Some(Self::OzmaFsRelease),
            13 => Some(Self::OzmaFsSnapshot),
            14 => Some(Self::OzmaFsCommittedFeed),
            15 => Some(Self::OzmaFsIndexQuery),
            16 => Some(Self::OzmaFsObserve),
            17 => Some(Self::OzmaFsWarm),
            18 => Some(Self::OzmaFsResidencyRead),
            19 => Some(Self::OzmaFsResidencyRelease),
            20 => Some(Self::OzmaLogAppend),
            21 => Some(Self::OzmaLogTail),
            22 => Some(Self::OzmaLogExport),
            23 => Some(Self::OzmaFsSessionOpen),
            24 => Some(Self::OzmaFsSessionJoin),
            25 => Some(Self::OzmaFsSessionPropose),
            26 => Some(Self::OzmaFsSessionObserve),
            27 => Some(Self::OzmaFsSessionRevoke),
            28 => Some(Self::OzmaFsSessionClose),
            29 => Some(Self::OzmaFsSessionObservePayloads),
            30 => Some(Self::StatusRead),
            31 => Some(Self::MappingBootstrap),
            32 => Some(Self::OzmaFsResidencyRenew),
            33 => Some(Self::OzmaFsHttpOpen),
            34 => Some(Self::OzmaFsHttpSearch),
            35 => Some(Self::OzmaFsEntryLookup),
            36 => Some(Self::OzmaFsEntryFeed),
            37 => Some(Self::OzmaFsEntrySnapshot),
            44 => Some(Self::OzmaLogAppendSequenced),
            45 => Some(Self::OzmaLogHead),
            46 => Some(Self::OzmaFsEntryCreate),
            47 => Some(Self::OzmaFsEntryMove),
            _ => None,
        }
    }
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

#[derive(Serialize)]
struct Request<'a> {
    protocol_version: u16,
    request_id: &'a str,
    operation: Operation,
    payload: &'a Value,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    protocol_version: u16,
    request_id: String,
    result: Result<Value, BrokerFault>,
}

pub(crate) trait PipeIo {
    fn read_exact_until(&mut self, output: &mut [u8], deadline: Instant) -> io::Result<()>;
    fn write_all_until(&mut self, input: &[u8], deadline: Instant) -> io::Result<()>;
}

pub(crate) fn request_id(
    operation: Operation,
    payload: &Value,
) -> Result<String, serde_json::Error> {
    let canonical = serde_json::to_vec(&(operation, payload))?;
    let digest = Sha256::digest(canonical);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut id = String::with_capacity(64);
    for byte in digest {
        id.push(HEX[(byte >> 4) as usize] as char);
        id.push(HEX[(byte & 0x0f) as usize] as char);
    }
    Ok(id)
}

pub(crate) fn exchange<P: PipeIo>(
    pipe: &mut P,
    operation: Operation,
    payload: &Value,
    deadline: Instant,
) -> Result<Value, OzmaStatus> {
    let id = request_id(operation, payload).map_err(|_| OzmaStatus::InvalidJson)?;
    let request = serde_json::to_vec(&Request {
        protocol_version: PROTOCOL_VERSION,
        request_id: &id,
        operation,
        payload,
    })
    .map_err(|_| OzmaStatus::InvalidJson)?;
    if request.is_empty() || request.len() > MAX_FRAME_BYTES {
        return Err(OzmaStatus::MessageTooLarge);
    }
    let prefix = u32::try_from(request.len())
        .map_err(|_| OzmaStatus::MessageTooLarge)?
        .to_be_bytes();
    pipe.write_all_until(&prefix, deadline).map_err(map_io)?;
    pipe.write_all_until(&request, deadline).map_err(map_io)?;
    let mut prefix = [0; 4];
    pipe.read_exact_until(&mut prefix, deadline)
        .map_err(map_io)?;
    let len = u32::from_be_bytes(prefix) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(OzmaStatus::ProviderError);
    }
    let mut bytes = vec![0; len];
    pipe.read_exact_until(&mut bytes, deadline)
        .map_err(map_io)?;
    if bytes.len() > MAX_JSON_BYTES {
        return Err(OzmaStatus::MessageTooLarge);
    }
    let value = crate::parse_strict_json(&bytes).map_err(|_| OzmaStatus::InvalidJson)?;
    let response: Response = serde_json::from_value(value).map_err(|_| OzmaStatus::InvalidJson)?;
    if response.protocol_version != PROTOCOL_VERSION || response.request_id != id {
        return Err(OzmaStatus::ProviderError);
    }
    response.result.map_err(|fault| match fault {
        BrokerFault::InvalidRequest => OzmaStatus::InvalidArgument,
        BrokerFault::Denied => OzmaStatus::Denied,
        BrokerFault::Unsupported => OzmaStatus::UnsupportedOperation,
        BrokerFault::Conflict => OzmaStatus::Conflict,
        BrokerFault::NotFound => OzmaStatus::NotFound,
        BrokerFault::ResourceExhausted => OzmaStatus::ResourceExhausted,
        BrokerFault::Unavailable => OzmaStatus::Unavailable,
        BrokerFault::BackendUnavailable => OzmaStatus::Unavailable,
        BrokerFault::Uncertain => OzmaStatus::Uncertain,
    })
}

fn map_io(error: io::Error) -> OzmaStatus {
    if error.kind() == io::ErrorKind::InvalidInput {
        OzmaStatus::InvalidArgument
    } else {
        OzmaStatus::Unavailable
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Cursor;
    use std::io::Read;

    struct FakePipe {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }
    impl PipeIo for FakePipe {
        fn read_exact_until(&mut self, out: &mut [u8], _: Instant) -> io::Result<()> {
            self.input.read_exact(out)
        }
        fn write_all_until(&mut self, input: &[u8], _: Instant) -> io::Result<()> {
            self.output.extend_from_slice(input);
            Ok(())
        }
    }
    fn fake(response_result: Value, alter_id: bool) -> FakePipe {
        let id = request_id(Operation::SettingsGet, &json!({"key":"theme"})).unwrap();
        let response = json!({"protocol_version":1,"request_id":if alter_id { "wrong".to_owned() } else { id },"result":response_result});
        let body = serde_json::to_vec(&response).unwrap();
        fake_bytes(body)
    }

    fn fake_bytes(body: Vec<u8>) -> FakePipe {
        let mut frame = (body.len() as u32).to_be_bytes().to_vec();
        frame.extend(body);
        FakePipe {
            input: Cursor::new(frame),
            output: Vec::new(),
        }
    }

    #[test]
    fn shared_wire_vector_matches_request_digest_envelope_and_responses() {
        let vectors: Value =
            serde_json::from_str(include_str!("../contracts/wire-vectors-v1.json")).unwrap();
        assert_eq!(vectors["contract_version"], 1);
        let broker = &vectors["broker"];
        let payload: Value =
            serde_json::from_str(broker["payload_json"].as_str().unwrap()).unwrap();
        let canonical = serde_json::to_string(&(Operation::SettingsGet, &payload)).unwrap();
        assert_eq!(canonical, broker["canonical_request_id_input_json"]);
        let id = request_id(Operation::SettingsGet, &payload).unwrap();
        assert_eq!(id, broker["request_id_sha256"]);
        let request = serde_json::to_string(&Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: &id,
            operation: Operation::SettingsGet,
            payload: &payload,
        })
        .unwrap();
        assert_eq!(request, broker["request_json"]);

        let success: Response =
            serde_json::from_str(broker["success_response_json"].as_str().unwrap()).unwrap();
        assert_eq!(success.protocol_version, PROTOCOL_VERSION);
        assert_eq!(success.request_id, id);
        assert_eq!(
            serde_json::to_string(&success).unwrap(),
            broker["success_response_json"]
        );
        assert!(matches!(
            success.result,
            Ok(ref value) if value == &json!({"value":"dark"})
        ));
        let denied: Response =
            serde_json::from_str(broker["denied_response_json"].as_str().unwrap()).unwrap();
        assert_eq!(denied.protocol_version, PROTOCOL_VERSION);
        assert_eq!(denied.request_id, id);
        assert_eq!(
            serde_json::to_string(&denied).unwrap(),
            broker["denied_response_json"]
        );
        assert!(matches!(denied.result, Err(BrokerFault::Denied)));
    }

    #[test]
    fn fake_pipe_checks_framing_payload_identity_and_typed_faults() {
        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        let payload = json!({"key":"theme"});
        let mut pipe = fake(json!({"Err":"denied"}), false);
        assert_eq!(
            exchange(&mut pipe, Operation::SettingsGet, &payload, deadline),
            Err(OzmaStatus::Denied)
        );
        let len = u32::from_be_bytes(pipe.output[..4].try_into().unwrap()) as usize;
        let request: Value = serde_json::from_slice(&pipe.output[4..4 + len]).unwrap();
        assert_eq!(request["operation"], "settings_get");
        assert_eq!(request["payload"], payload);
        let fields = request
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            fields,
            ["operation", "payload", "protocol_version", "request_id"]
                .into_iter()
                .map(str::to_owned)
                .collect()
        );
        assert!(!request.as_object().unwrap().contains_key("caller_id"));
        assert!(!request.as_object().unwrap().contains_key("app_id"));

        let mut mismatch = fake(json!({"Ok":null}), true);
        assert_eq!(
            exchange(&mut mismatch, Operation::SettingsGet, &payload, deadline),
            Err(OzmaStatus::ProviderError)
        );
    }

    #[test]
    fn fake_pipe_enforces_request_and_response_frame_bounds() {
        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        let large = json!({"value":"x".repeat(MAX_FRAME_BYTES)});
        let mut no_response = FakePipe {
            input: Cursor::new(Vec::new()),
            output: Vec::new(),
        };
        assert_eq!(
            exchange(&mut no_response, Operation::SettingsPut, &large, deadline),
            Err(OzmaStatus::MessageTooLarge)
        );
        assert!(no_response.output.is_empty());

        let mut oversized_prefix = (u32::try_from(MAX_FRAME_BYTES + 1).unwrap())
            .to_be_bytes()
            .to_vec();
        let mut bad_server = FakePipe {
            input: Cursor::new(std::mem::take(&mut oversized_prefix)),
            output: Vec::new(),
        };
        assert_eq!(
            exchange(
                &mut bad_server,
                Operation::SettingsGet,
                &json!({"key":"x"}),
                deadline
            ),
            Err(OzmaStatus::ProviderError)
        );
    }

    #[test]
    fn exact_retry_after_lost_reply_reuses_request_id() {
        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        let payload = json!({"key":"theme","value":"dark","expected_revision":0});
        let mut lost_reply = FakePipe {
            input: Cursor::new(Vec::new()),
            output: Vec::new(),
        };
        assert_eq!(
            exchange(&mut lost_reply, Operation::SettingsPut, &payload, deadline),
            Err(OzmaStatus::Unavailable)
        );
        let request_len = u32::from_be_bytes(lost_reply.output[..4].try_into().unwrap()) as usize;
        let first: Value = serde_json::from_slice(&lost_reply.output[4..4 + request_len]).unwrap();

        // Simulate the receipt replay returned after the caller reconnects.
        let response = json!({
            "protocol_version": PROTOCOL_VERSION,
            "request_id": first["request_id"],
            "result": {"Ok":{"accepted":true,"revision":1}},
        });
        let mut replayed = fake_bytes(serde_json::to_vec(&response).unwrap());
        assert_eq!(
            exchange(&mut replayed, Operation::SettingsPut, &payload, deadline),
            Ok(json!({"accepted":true,"revision":1}))
        );
        let retry_len = u32::from_be_bytes(replayed.output[..4].try_into().unwrap()) as usize;
        let retry: Value = serde_json::from_slice(&replayed.output[4..4 + retry_len]).unwrap();
        assert_eq!(retry["request_id"], first["request_id"]);
        assert_eq!(retry["payload"], payload);
    }

    #[test]
    fn sequenced_log_retry_after_lost_reply_reuses_id_and_expected_sequence() {
        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        let payload = json!({
            "stream":"events",
            "expected_previous_sequence":7,
            "payload":[1,2,3]
        });
        let mut lost_reply = FakePipe {
            input: Cursor::new(Vec::new()),
            output: Vec::new(),
        };
        assert_eq!(
            exchange(
                &mut lost_reply,
                Operation::OzmaLogAppendSequenced,
                &payload,
                deadline
            ),
            Err(OzmaStatus::Unavailable)
        );
        let first_len = u32::from_be_bytes(lost_reply.output[..4].try_into().unwrap()) as usize;
        let first: Value = serde_json::from_slice(&lost_reply.output[4..4 + first_len]).unwrap();
        assert_eq!(first["operation"], "ozma_log_append_sequenced");
        assert_eq!(first["payload"]["expected_previous_sequence"], 7);

        let response = json!({
            "protocol_version": PROTOCOL_VERSION,
            "request_id": first["request_id"],
            "result": {"Ok":{"sequence":8,"digest":"event","replayed":true}},
        });
        let mut replayed = fake_bytes(serde_json::to_vec(&response).unwrap());
        assert_eq!(
            exchange(
                &mut replayed,
                Operation::OzmaLogAppendSequenced,
                &payload,
                deadline
            ),
            Ok(json!({"sequence":8,"digest":"event","replayed":true}))
        );
        let retry_len = u32::from_be_bytes(replayed.output[..4].try_into().unwrap()) as usize;
        let retry: Value = serde_json::from_slice(&replayed.output[4..4 + retry_len]).unwrap();
        assert_eq!(retry["request_id"], first["request_id"]);
        assert_eq!(retry["payload"]["expected_previous_sequence"], 7);
    }

    #[test]
    fn request_id_is_canonical_and_changes_with_operation_or_body() {
        let first = json!({"key":"theme","value":"dark","expected_revision":4});
        let reordered = json!({"expected_revision":4,"value":"dark","key":"theme"});
        let changed = json!({"key":"theme","value":"light","expected_revision":4});

        let original_id = request_id(Operation::SettingsPut, &first).unwrap();
        assert_eq!(
            original_id,
            request_id(Operation::SettingsPut, &reordered).unwrap(),
            "object key order must not change an exact retry identity"
        );
        assert_ne!(
            original_id,
            request_id(Operation::SettingsPut, &changed).unwrap(),
            "changed settings content must not reuse the original receipt key"
        );
        assert_ne!(
            original_id,
            request_id(Operation::SettingsGet, &first).unwrap(),
            "a distinct operation must not reuse the mutation receipt key"
        );
    }

    #[test]
    fn every_broker_fault_keeps_its_typed_status() {
        let cases = [
            ("invalid_request", OzmaStatus::InvalidArgument),
            ("denied", OzmaStatus::Denied),
            ("unsupported", OzmaStatus::UnsupportedOperation),
            ("conflict", OzmaStatus::Conflict),
            ("not_found", OzmaStatus::NotFound),
            ("resource_exhausted", OzmaStatus::ResourceExhausted),
            ("unavailable", OzmaStatus::Unavailable),
            ("uncertain", OzmaStatus::Uncertain),
        ];
        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        for (fault, expected) in cases {
            let mut pipe = fake(json!({"Err":fault}), false);
            assert_eq!(
                exchange(
                    &mut pipe,
                    Operation::SettingsGet,
                    &json!({"key":"theme"}),
                    deadline
                ),
                Err(expected),
                "fault {fault} must preserve its public status"
            );
        }
    }

    #[test]
    fn malformed_duplicate_or_unknown_response_fields_are_rejected() {
        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        let duplicate =
            br#"{"protocol_version":1,"request_id":"x","request_id":"x","result":{"Ok":null}}"#
                .to_vec();
        let mut duplicate_pipe = fake_bytes(duplicate);
        assert_eq!(
            exchange(
                &mut duplicate_pipe,
                Operation::SettingsGet,
                &json!({"key":"theme"}),
                deadline
            ),
            Err(OzmaStatus::InvalidJson)
        );

        let id = request_id(Operation::SettingsGet, &json!({"key":"theme"})).unwrap();
        let unknown =
            json!({"protocol_version":1,"request_id":id,"result":{"Ok":null},"identity":"forged"});
        let mut unknown_pipe = fake_bytes(serde_json::to_vec(&unknown).unwrap());
        assert_eq!(
            exchange(
                &mut unknown_pipe,
                Operation::SettingsGet,
                &json!({"key":"theme"}),
                deadline
            ),
            Err(OzmaStatus::InvalidJson)
        );
    }

    #[test]
    fn operation_codes_and_wire_names_match_broker_for_all_routes() {
        assert!(matches!(
            Operation::from_code(7),
            Some(Operation::OzmaFsGet)
        ));
        assert!(matches!(
            Operation::from_code(8),
            Some(Operation::OzmaFsPut)
        ));
        assert!(matches!(
            Operation::from_code(9),
            Some(Operation::OzmaFsOpen)
        ));
        assert!(matches!(
            Operation::from_code(10),
            Some(Operation::OzmaFsRead)
        ));
        assert!(matches!(
            Operation::from_code(11),
            Some(Operation::OzmaFsRenew)
        ));
        assert!(matches!(
            Operation::from_code(12),
            Some(Operation::OzmaFsRelease)
        ));
        assert!(matches!(
            Operation::from_code(13),
            Some(Operation::OzmaFsSnapshot)
        ));
        assert!(matches!(
            Operation::from_code(14),
            Some(Operation::OzmaFsCommittedFeed)
        ));
        assert!(matches!(
            Operation::from_code(15),
            Some(Operation::OzmaFsIndexQuery)
        ));
        assert!(matches!(
            Operation::from_code(16),
            Some(Operation::OzmaFsObserve)
        ));
        assert_eq!(
            serde_json::to_string(&Operation::from_code(13).unwrap()).unwrap(),
            "\"ozma_fs_snapshot\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(14).unwrap()).unwrap(),
            "\"ozma_fs_committed_feed\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(15).unwrap()).unwrap(),
            "\"ozma_fs_index_query\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(16).unwrap()).unwrap(),
            "\"ozma_fs_observe\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(44).unwrap()).unwrap(),
            "\"ozma_log_append_sequenced\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(45).unwrap()).unwrap(),
            "\"ozma_log_head\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(46).unwrap()).unwrap(),
            "\"ozma_fs_entry_create\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(47).unwrap()).unwrap(),
            "\"ozma_fs_entry_move\""
        );
        let create_payload = serde_json::json!({
            "item":"readme",
            "path":"/docs/readme.md",
            "replace":false
        });
        let create_id = request_id(Operation::from_code(46).unwrap(), &create_payload).unwrap();
        assert_eq!(
            create_id,
            request_id(Operation::from_code(46).unwrap(), &create_payload).unwrap()
        );
        assert_ne!(
            create_id,
            request_id(
                Operation::from_code(46).unwrap(),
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
            request_id(Operation::from_code(47).unwrap(), &create_payload).unwrap()
        );
        let first = request_id(
            Operation::from_code(44).unwrap(),
            &serde_json::json!({
                "stream":"events",
                "expected_previous_sequence":0,
                "payload":[1,2,3]
            }),
        )
        .unwrap();
        let retry = request_id(
            Operation::from_code(44).unwrap(),
            &serde_json::json!({
                "stream":"events",
                "expected_previous_sequence":0,
                "payload":[1,2,3]
            }),
        )
        .unwrap();
        let next = request_id(
            Operation::from_code(44).unwrap(),
            &serde_json::json!({
                "stream":"events",
                "expected_previous_sequence":1,
                "payload":[1,2,3]
            }),
        )
        .unwrap();
        assert_eq!(first, retry);
        assert_ne!(first, next);
        assert!(matches!(
            Operation::from_code(17),
            Some(Operation::OzmaFsWarm)
        ));
        assert!(matches!(
            Operation::from_code(18),
            Some(Operation::OzmaFsResidencyRead)
        ));
        assert!(matches!(
            Operation::from_code(19),
            Some(Operation::OzmaFsResidencyRelease)
        ));
        assert!(matches!(
            Operation::from_code(32),
            Some(Operation::OzmaFsResidencyRenew)
        ));
        assert!(matches!(
            Operation::from_code(33),
            Some(Operation::OzmaFsHttpOpen)
        ));
        assert!(matches!(
            Operation::from_code(34),
            Some(Operation::OzmaFsHttpSearch)
        ));
        assert_eq!(
            serde_json::to_string(&Operation::from_code(17).unwrap()).unwrap(),
            "\"ozma_fs_warm\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(18).unwrap()).unwrap(),
            "\"ozma_fs_residency_read\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(32).unwrap()).unwrap(),
            "\"ozma_fs_residency_renew\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(33).unwrap()).unwrap(),
            "\"ozma_fs_http_open\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(34).unwrap()).unwrap(),
            "\"ozma_fs_http_search\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(35).unwrap()).unwrap(),
            "\"ozma_fs_entry_lookup\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(36).unwrap()).unwrap(),
            "\"ozma_fs_entry_feed\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(37).unwrap()).unwrap(),
            "\"ozma_fs_entry_snapshot\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(19).unwrap()).unwrap(),
            "\"ozma_fs_residency_release\""
        );
        assert!(matches!(
            Operation::from_code(20),
            Some(Operation::OzmaLogAppend)
        ));
        assert!(matches!(
            Operation::from_code(21),
            Some(Operation::OzmaLogTail)
        ));
        assert!(matches!(
            Operation::from_code(22),
            Some(Operation::OzmaLogExport)
        ));
        assert_eq!(
            serde_json::to_string(&Operation::from_code(20).unwrap()).unwrap(),
            "\"ozma_log_append\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(21).unwrap()).unwrap(),
            "\"ozma_log_tail\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(22).unwrap()).unwrap(),
            "\"ozma_log_export\""
        );
        assert!(matches!(
            Operation::from_code(23),
            Some(Operation::OzmaFsSessionOpen)
        ));
        assert!(matches!(
            Operation::from_code(24),
            Some(Operation::OzmaFsSessionJoin)
        ));
        assert!(matches!(
            Operation::from_code(25),
            Some(Operation::OzmaFsSessionPropose)
        ));
        assert!(matches!(
            Operation::from_code(26),
            Some(Operation::OzmaFsSessionObserve)
        ));
        assert!(matches!(
            Operation::from_code(27),
            Some(Operation::OzmaFsSessionRevoke)
        ));
        assert!(matches!(
            Operation::from_code(28),
            Some(Operation::OzmaFsSessionClose)
        ));
        assert_eq!(
            serde_json::to_string(&Operation::from_code(23).unwrap()).unwrap(),
            "\"ozma_fs_session_open\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(24).unwrap()).unwrap(),
            "\"ozma_fs_session_join\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(25).unwrap()).unwrap(),
            "\"ozma_fs_session_propose\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(26).unwrap()).unwrap(),
            "\"ozma_fs_session_observe\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(27).unwrap()).unwrap(),
            "\"ozma_fs_session_revoke\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(28).unwrap()).unwrap(),
            "\"ozma_fs_session_close\""
        );
        assert!(matches!(
            Operation::from_code(29),
            Some(Operation::OzmaFsSessionObservePayloads)
        ));
        assert_eq!(
            serde_json::to_string(&Operation::from_code(29).unwrap()).unwrap(),
            "\"ozma_fs_session_observe_payloads\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(30).unwrap()).unwrap(),
            "\"status_read\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(31).unwrap()).unwrap(),
            "\"mapping_bootstrap\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(7).unwrap()).unwrap(),
            "\"ozma_fs_get\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(8).unwrap()).unwrap(),
            "\"ozma_fs_put\""
        );
        assert!(matches!(
            Operation::from_code(9),
            Some(Operation::OzmaFsOpen)
        ));
        assert!(matches!(
            Operation::from_code(10),
            Some(Operation::OzmaFsRead)
        ));
        assert!(matches!(
            Operation::from_code(11),
            Some(Operation::OzmaFsRenew)
        ));
        assert!(matches!(
            Operation::from_code(12),
            Some(Operation::OzmaFsRelease)
        ));
        assert_eq!(
            serde_json::to_string(&Operation::from_code(9).unwrap()).unwrap(),
            "\"ozma_fs_open\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(10).unwrap()).unwrap(),
            "\"ozma_fs_read\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(11).unwrap()).unwrap(),
            "\"ozma_fs_renew\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(12).unwrap()).unwrap(),
            "\"ozma_fs_release\""
        );
        assert!(matches!(
            Operation::from_code(17),
            Some(Operation::OzmaFsWarm)
        ));
        assert!(matches!(
            Operation::from_code(18),
            Some(Operation::OzmaFsResidencyRead)
        ));
        assert!(matches!(
            Operation::from_code(19),
            Some(Operation::OzmaFsResidencyRelease)
        ));
        assert_eq!(
            serde_json::to_string(&Operation::from_code(17).unwrap()).unwrap(),
            "\"ozma_fs_warm\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(18).unwrap()).unwrap(),
            "\"ozma_fs_residency_read\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(19).unwrap()).unwrap(),
            "\"ozma_fs_residency_release\""
        );
        assert!(matches!(
            Operation::from_code(20),
            Some(Operation::OzmaLogAppend)
        ));
        assert!(matches!(
            Operation::from_code(21),
            Some(Operation::OzmaLogTail)
        ));
        assert!(matches!(
            Operation::from_code(22),
            Some(Operation::OzmaLogExport)
        ));
        assert_eq!(
            serde_json::to_string(&Operation::from_code(20).unwrap()).unwrap(),
            "\"ozma_log_append\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(21).unwrap()).unwrap(),
            "\"ozma_log_tail\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(22).unwrap()).unwrap(),
            "\"ozma_log_export\""
        );
        assert!(matches!(
            Operation::from_code(23),
            Some(Operation::OzmaFsSessionOpen)
        ));
        assert!(matches!(
            Operation::from_code(24),
            Some(Operation::OzmaFsSessionJoin)
        ));
        assert!(matches!(
            Operation::from_code(25),
            Some(Operation::OzmaFsSessionPropose)
        ));
        assert!(matches!(
            Operation::from_code(26),
            Some(Operation::OzmaFsSessionObserve)
        ));
        assert!(matches!(
            Operation::from_code(27),
            Some(Operation::OzmaFsSessionRevoke)
        ));
        assert!(matches!(
            Operation::from_code(28),
            Some(Operation::OzmaFsSessionClose)
        ));
        assert_eq!(
            serde_json::to_string(&Operation::from_code(23).unwrap()).unwrap(),
            "\"ozma_fs_session_open\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(24).unwrap()).unwrap(),
            "\"ozma_fs_session_join\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(25).unwrap()).unwrap(),
            "\"ozma_fs_session_propose\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(26).unwrap()).unwrap(),
            "\"ozma_fs_session_observe\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(27).unwrap()).unwrap(),
            "\"ozma_fs_session_revoke\""
        );
        assert_eq!(
            serde_json::to_string(&Operation::from_code(28).unwrap()).unwrap(),
            "\"ozma_fs_session_close\""
        );
        assert!(matches!(
            Operation::from_code(29),
            Some(Operation::OzmaFsSessionObservePayloads)
        ));
    }
}
