#!/usr/bin/env python3
"""Check build-family declarations are complete and linked to the work ledger."""
import json
import re
from pathlib import Path

root = Path(__file__).resolve().parent.parent
matrix_path = root / "docs/build-families/matrix.json"
ledger_path = root / "docs/work-ledger.json"
def validate(matrix: dict, ledger: dict, sdk_abi_version: str) -> set[str]:
    if matrix.get("matrix_version") != 1:
        raise ValueError("unsupported build-family matrix version")
    if matrix.get("profile_id") != ledger.get("profile_id"):
        raise ValueError("build-family matrix and ledger profile mismatch")
    if not isinstance(matrix.get("qualification_policy"), str) or not matrix["qualification_policy"].strip():
        raise ValueError("qualification policy must distinguish declarations from evidence")
    entries = matrix.get("families")
    if not isinstance(entries, list) or not entries:
        raise ValueError("build-family matrix must contain families")
    ledger_ids = {entry.get("id") for entry in ledger.get("entries", []) if isinstance(entry, dict)}
    seen = set()
    for family in entries:
        family_id = family.get("id", "<unknown>")
        expected_fields = {"id", "profile", "kind", "target", "inputs", "required_evidence", "sdk_contracts"}
        if set(family) != expected_fields:
            raise ValueError(f"invalid family fields: {family_id}")
        if not isinstance(family_id, str) or not family_id.startswith("family-") or family_id in seen:
            raise ValueError(f"empty or duplicate family id: {family_id!r}")
        if family_id not in ledger_ids:
            raise ValueError(f"family {family_id} has no work-ledger entry")
        seen.add(family_id)
        for field in ("profile", "kind", "target"):
            if not isinstance(family[field], str) or not family[field].strip():
                raise ValueError(f"{family_id}: {field} must be a non-empty string")
        for field in ("inputs", "required_evidence"):
            values = family[field]
            if not isinstance(values, list) or not values or not all(isinstance(value, str) and value.strip() for value in values) or len(set(values)) != len(values):
                raise ValueError(f"{family_id}: {field} must be a non-empty unique list")

        contracts = family["sdk_contracts"]
        if not isinstance(contracts, list) or not contracts:
            raise ValueError(f"{family_id}: sdk_contracts must be non-empty")
        contract_ids = set()
        for contract in contracts:
            if set(contract) not in (
                {"id", "version", "maturity", "source"},
                {"id", "version", "maturity", "source", "revision"},
            ):
                raise ValueError(f"{family_id}: malformed SDK contract declaration")
            contract_id = contract["id"]
            if not isinstance(contract_id, str) or not contract_id or contract_id in contract_ids:
                raise ValueError(f"{family_id}: empty or duplicate SDK contract id")
            contract_ids.add(contract_id)
            if not isinstance(contract["version"], str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", contract["version"]):
                raise ValueError(f"{family_id}: SDK contract version must be numeric and pinned")
            if contract["maturity"] not in ("draft", "development"):
                raise ValueError(f"{family_id}: SDK contract maturity must be draft or development")
            if not isinstance(contract["source"], str) or not contract["source"].strip():
                raise ValueError(f"{family_id}: SDK contract source is required")
            if contract_id == "ozmaos-c-abi":
                if contract["version"] != sdk_abi_version or contract["maturity"] != "development":
                    raise ValueError(f"{family_id}: C ABI declaration must match the development header version {sdk_abi_version}")
            if contract_id == "org.ozma.fs":
                if contract["maturity"] != "draft" or contract.get("revision") != "292e4c2" or "292e4c2" not in contract["source"]:
                    raise ValueError(f"{family_id}: OzmaFS profile must pin draft SDK revision 292e4c2")
    required = {item for item in ledger_ids if item.startswith("family-")}
    if seen != required:
        raise ValueError(f"family declarations differ from ledger: missing={sorted(required-seen)}, extra={sorted(seen-required)}")
    return seen


def main() -> None:
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    header = (root / "sdk/c-abi/include/ozmaos_sdk.h").read_text(encoding="utf-8")
    abi_match = re.search(r"#define OZMA_SDK_ABI_VERSION UINT32_C\(0x([0-9a-fA-F]{8})\)", header)
    if abi_match is None:
        raise SystemExit("cannot read C ABI version from public header")
    abi_raw = int(abi_match.group(1), 16)
    abi_version = f"{abi_raw >> 16}.{abi_raw & 0xffff}"
    try:
        seen = validate(matrix, ledger, abi_version)
    except ValueError as error:
        raise SystemExit(str(error)) from error
    print(f"{matrix_path.relative_to(root)}: {len(seen)} family declarations linked; SDK pins are draft/development declarations, not conformance")


if __name__ == "__main__":
    main()
