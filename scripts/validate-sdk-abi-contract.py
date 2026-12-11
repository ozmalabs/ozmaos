#!/usr/bin/env python3
"""Check the shared broker-fault vector against Rust and public C mappings."""

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "sdk/c-abi/contracts/broker-faults-v1.json"
HEADER = ROOT / "sdk/c-abi/include/ozmaos_sdk.h"
RUST = ROOT / "sdk/c-abi/src/lib.rs"
UNIX = ROOT / "sdk/c-abi/src/unix_provider.rs"
WINDOWS = ROOT / "sdk/c-abi/src/named_pipe_protocol.rs"
BROKER = ROOT / "core/ozmad/src/broker.rs"
BROKER_CONTRACTS = ROOT / "contracts/broker/src/lib.rs"


def fail(message: str) -> None:
    raise SystemExit(f"SDK ABI contract: {message}")


contract = json.loads(CONTRACT.read_text(encoding="utf-8"))
if contract.get("contract_version") != 1 or contract.get("broker_protocol_version") != 1:
    fail("unsupported contract version")
for source in (BROKER_CONTRACTS, UNIX, WINDOWS):
    text = source.read_text(encoding="utf-8")
    match = re.search(r"(?:pub\(crate\)\s+)?const PROTOCOL_VERSION: u16 = (\d+);", text)
    if not match or int(match.group(1)) != contract["broker_protocol_version"]:
        fail(f"{source.relative_to(ROOT)} protocol version differs from shared vector")
broker_text = BROKER.read_text(encoding="utf-8")
if not re.search(
    r"pub const PROTOCOL_VERSION: u16 = ozmaos_broker_contracts::PROTOCOL_VERSION;",
    broker_text,
):
    fail("Core broker protocol version no longer re-exports the shared broker contract")
faults = contract.get("faults")
if not isinstance(faults, dict) or not faults:
    fail("faults must be a non-empty object")

header_text = HEADER.read_text(encoding="utf-8")
header_statuses = {
    name: int(value)
    for name, value in re.findall(r"OZMA_STATUS_([A-Z_]+)\s*=\s*(\d+)", header_text)
}
rust_text = RUST.read_text(encoding="utf-8")
rust_enum = re.search(r"pub enum OzmaStatus\s*\{([^}]*)\}", rust_text, re.S)
if not rust_enum:
    fail("Rust OzmaStatus enum not found")
rust_statuses = {
    re.sub(r"(?<!^)(?=[A-Z])", "_", name).upper(): int(value)
    for name, value in re.findall(r"^\s*(\w+)\s*=\s*(\d+)\s*,?\s*$", rust_enum.group(1), re.M)
}
if header_statuses != rust_statuses:
    fail(f"C header and Rust status numbers differ: {header_statuses} != {rust_statuses}")


def provider_mapping(path: pathlib.Path) -> dict[str, str]:
    source = path.read_text(encoding="utf-8")
    mapping: dict[str, str] = {}
    for fault, status in re.findall(
        r"BrokerFault::(\w+)\s*=>\s*OzmaStatus::(\w+)", source
    ):
        mapping[re.sub(r"(?<!^)(?=[A-Z])", "_", fault).lower()] = re.sub(
            r"(?<!^)(?=[A-Z])", "_", status
        ).upper()
    return mapping


expected = faults
for provider in (UNIX, WINDOWS):
    actual = provider_mapping(provider)
    if actual != expected:
        fail(f"{provider.relative_to(ROOT)} fault mapping differs: {actual} != {expected}")
    for status in expected.values():
        if status not in header_statuses:
            fail(f"contract references missing C status {status}")

print(f"{CONTRACT.relative_to(ROOT)}: {len(faults)} broker faults match C, Unix, and Windows mappings")
