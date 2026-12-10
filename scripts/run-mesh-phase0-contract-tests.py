#!/usr/bin/env python3
"""Execute the Rust tests named by the draft mesh Phase 0 contract map."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "docs/mesh-phase0-contract-map.json"
RUN_COUNT = re.compile(r"^running (\d+) tests?$", re.MULTILINE)


def fail(message: str) -> None:
    raise SystemExit(f"{MAP.relative_to(ROOT)}: {message}")


def load_contracts(path: Path) -> list[dict[str, str]]:
    """Load uniquely named contracts and selectors before invoking Cargo."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"cannot load map: {error}")

    contracts = data.get("contracts") if isinstance(data, dict) else None
    if not isinstance(contracts, list) or not contracts:
        fail("contracts must be a nonempty list")

    ids: set[str] = set()
    selectors: set[str] = set()
    for item in contracts:
        if not isinstance(item, dict):
            fail("contract record must be an object")
        contract_id = item.get("id")
        selector = item.get("test_selector")
        if not isinstance(contract_id, str) or not contract_id.strip():
            fail("contract id must be a nonempty string")
        if contract_id in ids:
            fail(f"duplicate contract id: {contract_id}")
        ids.add(contract_id)
        if not isinstance(selector, str) or not selector.strip():
            fail(f"invalid test selector for {contract_id}")
        if selector in selectors:
            fail(f"duplicate test selector: {selector}")
        selectors.add(selector)
    return contracts


def main() -> None:
    contracts = load_contracts(MAP)
    total = 0
    for item in contracts:
        contract_id = item["id"]
        selector = item["test_selector"]
        command = ["cargo", "test", "-p", "ozmad", "--lib", selector]
        print(f"== {contract_id}: cargo test -p ozmad --lib {selector} ==", flush=True)
        result = subprocess.run(
            command,
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
        if result.stdout:
            print(result.stdout, end="" if result.stdout.endswith("\n") else "\n")
        if result.returncode:
            raise SystemExit(f"{contract_id}: cargo test exited with {result.returncode}")
        matched = sum(int(count) for count in RUN_COUNT.findall(result.stdout))
        if matched == 0:
            raise SystemExit(f"{contract_id}: selector matched zero Rust tests: {selector}")
        total += matched
        print(f"{contract_id}: passed ({matched} test(s))", flush=True)

    print(f"mesh Phase 0 contract selectors passed: {len(contracts)} selectors, {total} tests")


if __name__ == "__main__":
    main()
