#!/usr/bin/env python3
"""Run available Rust and C ABI schema/wire conformance checks.

This development runner checks the checked-in ABI/error/wire vectors, the Rust
SDK implementation, and the Linux C/C++ clients against the Unix fake broker.
It is not a native Windows/macOS execution or production qualification tool.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(label: str, command: list[str], records: list[dict[str, object]]) -> None:
    print(f"== {label}: {' '.join(command)} ==", flush=True)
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
    record: dict[str, object] = {
        "label": label,
        "command": command,
        "exit_code": result.returncode,
        "result": "passed" if result.returncode == 0 else "failed",
    }
    rust_counts = [int(n) for n in re.findall(r"test result: ok\. (\d+) passed;", result.stdout)]
    if rust_counts:
        record["rust_tests_passed"] = sum(rust_counts)
    records.append(record)
    if result.returncode:
        raise SystemExit(f"{label}: command exited with {result.returncode}")


def version(command: list[str]) -> str:
    try:
        result = subprocess.run(command, cwd=ROOT, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, check=False)
    except OSError as error:
        return f"unavailable: {error}"
    return result.stdout.strip().splitlines()[0] if result.stdout.strip() else "unavailable"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="write a JSON run report to this path")
    args = parser.parse_args()

    records: list[dict[str, object]] = []
    commands = [
        ("broker fault and status mapping", [sys.executable, "scripts/validate-sdk-abi-contract.py"]),
        ("wire vectors and C projection", [sys.executable, "scripts/validate-sdk-wire-vectors.py"]),
        ("Rust C ABI implementation", ["cargo", "test", "-p", "ozmaos-sdk-c-abi", "--", "--test-threads=1"]),
        ("Linux C/C++ clients and Unix fake broker", ["bash", "scripts/test-c-abi-sdk.sh"]),
    ]
    for label, command in commands:
        run(label, command, records)

    report = {
        "report_version": 1,
        "classification": "development-conformance",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "rustc": version(["rustc", "--version"]),
            "cargo": version(["cargo", "--version"]),
            "cc": version(["cc", "--version"]),
            "cxx": version(["c++", "--version"]),
        },
        "inputs": {
            path: hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
            for path in [
                "sdk/c-abi/contracts/broker-faults-v1.json",
                "sdk/c-abi/contracts/wire-vectors-v1.json",
                "sdk/c-abi/include/ozmaos_wire_vectors_v1.h",
            ]
        },
        "checks": records,
        "limitations": [
            "C and C++ live execution uses Linux and a local Unix fake broker.",
            "Windows and macOS are compile-checked separately; native provider execution is not covered.",
            "Passing vectors and fake-broker tests do not establish production authorization, transport security, or provider qualification.",
        ],
    }
    serialized = json.dumps(report, indent=2) + "\n"
    if args.report:
        destination = args.report if args.report.is_absolute() else ROOT / args.report
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(serialized, encoding="utf-8")
        print(f"schema/wire report written: {destination}")
    print(f"schema/wire conformance passed: {len(records)} checks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
