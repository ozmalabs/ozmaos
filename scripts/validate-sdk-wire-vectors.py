#!/usr/bin/env python3
"""Check language-neutral SDK wire vectors and the C fixture projection."""

from __future__ import annotations

import hashlib
import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
VECTOR_PATH = ROOT / "sdk/c-abi/contracts/wire-vectors-v1.json"
HEADER_PATH = ROOT / "sdk/c-abi/include/ozmaos_wire_vectors_v1.h"


def fail(message: str, vector_path: pathlib.Path | None = None) -> None:
    vector_path = vector_path or VECTOR_PATH
    try:
        label = vector_path.relative_to(ROOT)
    except ValueError:
        label = vector_path
    raise SystemExit(f"{label}: {message}")


def reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate object key {key!r}")
        result[key] = value
    return result


def load_wire_json(value: str) -> object:
    try:
        return json.loads(value, object_pairs_hook=reject_duplicate_keys)
    except (json.JSONDecodeError, ValueError) as error:
        fail(f"invalid embedded JSON: {error}")


def compact(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--vectors", type=pathlib.Path, default=VECTOR_PATH)
parser.add_argument("--header", type=pathlib.Path, default=HEADER_PATH)
parser.add_argument("--write-header", action="store_true", help="regenerate the C projection from valid JSON vectors")
args = parser.parse_args()
VECTOR_PATH = args.vectors
HEADER_PATH = args.header
try:
    vectors = json.loads(VECTOR_PATH.read_text(encoding="utf-8"), object_pairs_hook=reject_duplicate_keys)
except (json.JSONDecodeError, ValueError) as error:
    fail(f"invalid JSON: {error}")
if set(vectors) != {"contract_version", "abi_version", "broker", "status_flags_v1", "broker_operations"}:
    fail("unexpected top-level fields")
if vectors["contract_version"] != 1:
    fail("unsupported contract version")

abi = vectors["abi_version"]
if set(abi) != {"current", "cases"} or not isinstance(abi["cases"], list):
    fail("invalid ABI vector fields")
current = abi["current"]
if type(current) is not int or not 0 < current <= 0xFFFFFFFF:
    fail("invalid current ABI version")
for case in abi["cases"]:
    if set(case) != {"requested", "status", "supported"}:
        fail("invalid ABI case fields")
    requested = case["requested"]
    if type(requested) is not int or not 0 <= requested <= 0xFFFFFFFF:
        fail("invalid requested ABI version")
    compatible = requested >> 16 == current >> 16 and (requested & 0xFFFF) <= (current & 0xFFFF)
    expected_status = "ok" if compatible else "abi_mismatch"
    expected_supported = current if compatible else 0
    if (case["status"], case["supported"]) != (expected_status, expected_supported):
        fail(f"incorrect ABI negotiation result for 0x{requested:08x}")

broker = vectors["broker"]
required_broker = {
    "protocol_version", "operation_code", "operation", "payload_json",
    "canonical_request_id_input_json", "request_id_sha256", "request_json",
    "success_response_json", "denied_response_json",
}
if set(broker) != required_broker:
    fail("invalid broker vector fields")
payload = load_wire_json(broker["payload_json"])
canonical = compact([broker["operation"], payload])
if canonical != broker["canonical_request_id_input_json"]:
    fail("canonical digest input does not match operation and payload")
request_id = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
if request_id != broker["request_id_sha256"]:
    fail("request ID digest mismatch")
request = {
    "protocol_version": broker["protocol_version"],
    "request_id": request_id,
    "operation": broker["operation"],
    "payload": payload,
}
if compact(request) != broker["request_json"]:
    fail("request envelope does not match its fields")
success = {
    "protocol_version": broker["protocol_version"],
    "request_id": request_id,
    "result": {"Ok": {"value": "dark"}},
}
denied = {
    "protocol_version": broker["protocol_version"],
    "request_id": request_id,
    "result": {"Err": "denied"},
}
if compact(success) != broker["success_response_json"]:
    fail("success response envelope mismatch")
if compact(denied) != broker["denied_response_json"]:
    fail("denied response envelope mismatch")

status = vectors["status_flags_v1"]
if set(status) != {"profile", "generation", "sequence", "captured_at_ms", "payload_hex", "invalid_reserved_hex"}:
    fail("invalid status_flags_v1 fields")
if (not isinstance(status["profile"], str) or not status["profile"]
        or any(type(status[key]) is not int or status[key] <= 0 for key in ("generation", "sequence", "captured_at_ms"))):
    fail("status profile and snapshot pins must be nonempty/positive")
try:
    if any(not isinstance(status[key], str) or status[key] != status[key].lower() for key in ("payload_hex", "invalid_reserved_hex")):
        fail("status flags must be lowercase hexadecimal")
    flags = bytes.fromhex(status["payload_hex"])
    invalid_flags = bytes.fromhex(status["invalid_reserved_hex"])
except (TypeError, ValueError):
    fail("status flags must be lowercase hexadecimal")
if len(flags) != 1 or flags[0] & 0xF8 or flags[0] != 0x05:
    fail("status flags payload must pin the valid flags-v1 0x05 example")
if len(invalid_flags) != 1 or not (invalid_flags[0] & 0xF8):
    fail("status invalid vector must set a reserved flags-v1 bit")

operations = vectors["broker_operations"]
if operations != {
    "status_read": 30,
    "mapping_bootstrap": 31,
    "ozma_fs_residency_renew": 32,
    "ozma_fs_http_open": 33,
    "ozma_fs_http_search": 34,
    "ozma_fs_entry_lookup": 35,
    "ozma_fs_entry_feed": 36,
    "ozma_fs_entry_snapshot": 37,
    "ozma_log_append_sequenced": 44,
    "ozma_log_head": 45,
    "ozma_fs_entry_create": 46,
    "ozma_fs_entry_move": 47,
}:
    fail("broker operation codes do not match the status/bootstrap/OzmaFS contract")

cases = {case["requested"]: case for case in abi["cases"]}
for required in (0x00010000, current, 0x00010000 | ((current & 0xFFFF) + 1), 0x00020000):
    if required not in cases:
        fail(f"ABI vectors omit required case 0x{required:08x}")
previous_minor = current - 1
if previous_minor not in cases or cases[previous_minor]["status"] != "ok":
    fail("ABI vectors must prove compatibility with the immediately previous minor")
header = f'''#ifndef OZMAOS_WIRE_VECTORS_V1_H
#define OZMAOS_WIRE_VECTORS_V1_H

/* Generated contract fixture values. The JSON vector is canonical source. */
#define OZMA_VECTOR_ABI_CURRENT UINT32_C(0x{current:08x})
#define OZMA_VECTOR_ABI_PREVIOUS_MINOR UINT32_C(0x{previous_minor:08x})
#define OZMA_VECTOR_ABI_OLDEST_SUPPORTED UINT32_C(0x{min(cases):08x})
#define OZMA_VECTOR_ABI_NEWER_MINOR UINT32_C(0x{current + 1:08x})
#define OZMA_VECTOR_ABI_NEWER_MAJOR UINT32_C(0x{(current >> 16) + 1:04x}0000)
#define OZMA_VECTOR_STATUS_PROFILE "{status["profile"]}"
#define OZMA_VECTOR_STATUS_GENERATION UINT64_C({status["generation"]})
#define OZMA_VECTOR_STATUS_SEQUENCE UINT64_C({status["sequence"]})
#define OZMA_VECTOR_STATUS_CAPTURED_AT_MS UINT64_C({status["captured_at_ms"]})
#define OZMA_VECTOR_STATUS_FLAGS_V1 UINT8_C(0x{flags[0]:02x})
#define OZMA_VECTOR_STATUS_INVALID_RESERVED UINT8_C(0x{invalid_flags[0]:02x})
#define OZMA_VECTOR_OPERATION_STATUS_READ UINT32_C({operations["status_read"]})
#define OZMA_VECTOR_OPERATION_MAPPING_BOOTSTRAP UINT32_C({operations["mapping_bootstrap"]})
#define OZMA_VECTOR_OPERATION_OZMAFS_RESIDENCY_RENEW UINT32_C({operations["ozma_fs_residency_renew"]})
#define OZMA_VECTOR_OPERATION_OZMAFS_HTTP_OPEN UINT32_C({operations["ozma_fs_http_open"]})
#define OZMA_VECTOR_OPERATION_OZMAFS_HTTP_SEARCH UINT32_C({operations["ozma_fs_http_search"]})
#define OZMA_VECTOR_OPERATION_OZMAFS_ENTRY_LOOKUP UINT32_C({operations["ozma_fs_entry_lookup"]})
#define OZMA_VECTOR_OPERATION_OZMAFS_ENTRY_FEED UINT32_C({operations["ozma_fs_entry_feed"]})
#define OZMA_VECTOR_OPERATION_OZMAFS_ENTRY_SNAPSHOT UINT32_C({operations["ozma_fs_entry_snapshot"]})
#define OZMA_VECTOR_OPERATION_OZMALOG_APPEND_SEQUENCED UINT32_C({operations["ozma_log_append_sequenced"]})
#define OZMA_VECTOR_OPERATION_OZMALOG_HEAD UINT32_C({operations["ozma_log_head"]})
#define OZMA_VECTOR_OPERATION_OZMAFS_ENTRY_CREATE UINT32_C({operations["ozma_fs_entry_create"]})
#define OZMA_VECTOR_OPERATION_OZMAFS_ENTRY_MOVE UINT32_C({operations["ozma_fs_entry_move"]})
#define OZMA_VECTOR_OPERATION_CODE UINT32_C({broker["operation_code"]})
#define OZMA_VECTOR_OPERATION_NAME "{broker["operation"]}"
#define OZMA_VECTOR_PAYLOAD_JSON "{broker["payload_json"].replace(chr(34), chr(92) + chr(34))}"
#define OZMA_VECTOR_REQUEST_ID \\
    "{request_id}"
#define OZMA_VECTOR_REQUEST_JSON \\
    "{{\\"protocol_version\\":{broker["protocol_version"]},\\"request_id\\":\\"" OZMA_VECTOR_REQUEST_ID \\
    "\\",\\"operation\\":\\"{broker["operation"]}\\",\\"payload\\":{{\\"key\\":\\"theme\\"}}}}"
#define OZMA_VECTOR_SUCCESS_RESPONSE_JSON \\
    "{{\\"protocol_version\\":{broker["protocol_version"]},\\"request_id\\":\\"" OZMA_VECTOR_REQUEST_ID \\
    "\\",\\"result\\":{{\\"Ok\\":{{\\"value\\":\\"dark\\"}}}}}}"
#define OZMA_VECTOR_DENIED_RESPONSE_JSON \\
    "{{\\"protocol_version\\":{broker["protocol_version"]},\\"request_id\\":\\"" OZMA_VECTOR_REQUEST_ID \\
    "\\",\\"result\\":{{\\"Err\\":\\"denied\\"}}}}"

#endif
'''
if args.write_header:
    HEADER_PATH.write_text(header, encoding="utf-8")
elif HEADER_PATH.read_text(encoding="utf-8") != header:
    fail("C header projection is stale; regenerate it from the JSON vector")

print(f"{VECTOR_PATH}: ABI, envelope, digest, and response vectors valid")
print(f"{HEADER_PATH}: C fixture projection matches vectors")
