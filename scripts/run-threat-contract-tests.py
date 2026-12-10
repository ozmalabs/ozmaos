#!/usr/bin/env python3
"""Execute every named Rust test linked from the draft threat catalogue."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "docs/contracts/threat-contracts.json"
RUN_COUNT = re.compile(r"^running (\d+) tests?$", re.MULTILINE)


def fail(message: str) -> None:
    raise SystemExit(f"{CATALOG.relative_to(ROOT)}: {message}")


try:
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
except (OSError, json.JSONDecodeError) as error:
    fail(f"cannot load catalogue: {error}")

contracts = catalog.get("contracts") if isinstance(catalog, dict) else None
if not isinstance(contracts, list) or not contracts:
    fail("contracts must be a nonempty list")

selected = [item for item in contracts if isinstance(item, dict) and item.get("test_selector")]
if not selected:
    fail("no nonempty test selectors to execute")

total = 0
for item in selected:
    contract_id = item.get("id", "<unknown>")
    selector = item["test_selector"]
    if not isinstance(selector, str) or not selector.strip():
        fail(f"invalid test selector for {contract_id}")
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
    runs = [int(count) for count in RUN_COUNT.findall(result.stdout)]
    matched = sum(runs)
    if matched == 0:
        raise SystemExit(f"{contract_id}: selector matched zero Rust tests: {selector}")
    total += matched
    print(f"{contract_id}: passed ({matched} test(s))", flush=True)

print(f"threat contract selectors passed: {len(selected)} selectors, {total} tests")
