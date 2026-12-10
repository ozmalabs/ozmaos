#!/usr/bin/env python3
"""Run and record the synthetic local 3B joined-slice model test."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TRACE_PATH = ROOT / "docs/test-vectors/3b-local-joined-slice-v1.json"
SOURCES = [
    "core/ozmad/src/model/transition_model.rs",
    "core/ozmad/src/boot_integrity.rs",
    "core/ozmad/src/boot_integrity_claim.rs",
    "core/ozmad/src/private_settings.rs",
    "core/ozmad/src/update_transaction.rs",
    "docs/test-vectors/3b-local-boot-integrity-claim-v1.json",
]
SDK_COMMIT = "5a99252da31e8d0be9aaa2a19b164635be9a4349"
SDK_SCHEMA_SHA256 = "f2d5e43826f9c669040794f21f1ff32cfec4e0bf651fd1180937bbe91b53edc8"
SDK_CHECKER_SHA256 = "91d5e7bfbea937526078e5304542097502d91855029fb84e0cb9a485e12d1e35"
TEST_RESULT = re.compile(r"test result: ok\. (\d+) passed; (\d+) failed;")


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def version(command: list[str]) -> str:
    try:
        result = subprocess.run(
            command, cwd=ROOT, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, check=False,
        )
    except OSError as error:
        return f"unavailable: {error}"
    return result.stdout.strip().splitlines()[0] if result.stdout.strip() else "unavailable"


def validate_sdk_claim(checkout: Path | None) -> dict[str, str] | None:
    if checkout is None:
        return None
    checkout = checkout.resolve()
    try:
        commit = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=checkout, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"cannot identify pinned SDK checkout {checkout}: {error}")
    if commit != SDK_COMMIT:
        raise SystemExit(f"SDK checkout commit mismatch: expected {SDK_COMMIT}, got {commit}")
    schema = checkout / "spec/schemas/core/boot-integrity-claim-v1.schema.json"
    checker = checkout / "tools/boot_integrity.py"
    if digest(schema) != SDK_SCHEMA_SHA256 or digest(checker) != SDK_CHECKER_SHA256:
        raise SystemExit("pinned SDK schema/checker digest mismatch")
    fixture = ROOT / "docs/test-vectors/3b-local-boot-integrity-claim-v1.json"
    code = (
        "import json, sys, boot_integrity; "
        "boot_integrity.verify(json.load(open(sys.argv[1], encoding='utf-8'))); "
        "print('pinned SDK schema/checker accepted model claim')"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(checkout / "tools")
    result = subprocess.run(
        [sys.executable, "-c", code, str(fixture)], cwd=ROOT, env=env,
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
    )
    if result.returncode:
        raise SystemExit(f"pinned SDK claim validation failed:\n{result.stdout}")
    print(result.stdout.strip())
    return {
        "sdk_commit": commit,
        "schema_sha256": digest(schema),
        "checker_sha256": digest(checker),
        "result": "passed",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="write the run report as JSON")
    parser.add_argument(
        "--sdk-checkout", type=Path,
        default=Path(os.environ["OZMAOS_SDK_CHECKOUT"]) if os.environ.get("OZMAOS_SDK_CHECKOUT") else None,
        help="validate the claim fixture with the exact pinned SDK checkout",
    )
    args = parser.parse_args()

    trace = json.loads(TRACE_PATH.read_text(encoding="utf-8"))
    if (
        trace.get("trace_version") != 1
        or trace.get("classification") != "development-only"
        or trace.get("evidence_level") != "model-tested"
        or not isinstance(trace.get("steps"), list)
        or not trace["steps"]
        or not trace.get("limitations")
    ):
        raise SystemExit(f"{TRACE_PATH.relative_to(ROOT)}: invalid or overclaimed trace fixture")

    selector = trace["test_selector"]
    command = ["cargo", "test", "-p", "ozmad", "--bin", "ozmad", "--", selector]
    print(f"== local 3B trace: {' '.join(command)} ==", flush=True)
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
    matches = TEST_RESULT.findall(result.stdout)
    passed = sum(int(ok) for ok, _ in matches)
    failed = sum(int(count) for _, count in matches)
    if result.returncode or passed != 1 or failed != 0:
        raise SystemExit(
            f"3B joined local slice failed: exit={result.returncode}, "
            f"passed={passed}, failed={failed}; expected exactly one passing test"
        )

    sdk_validation = validate_sdk_claim(args.sdk_checkout)

    try:
        revision = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        revision = "unavailable"
    report = {
        "report_version": 1,
        "trace_id": trace["trace_id"],
        "classification": trace["classification"],
        "evidence_level": trace["evidence_level"],
        "result": "passed",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "platform": platform.platform(),
            "rustc": version(["rustc", "--version"]),
            "cargo": version(["cargo", "--version"]),
            "source_revision": revision,
        },
        "command": command,
        "test_counts": {"passed": passed, "failed": failed},
        "inputs": {
            "trace_fixture_sha256": digest(TRACE_PATH),
            "source_sha256": {path: digest(ROOT / path) for path in SOURCES},
        },
        "steps": trace["steps"],
        "limitations": trace["limitations"],
        "sdk_claim_validation": sdk_validation,
    }
    serialized = json.dumps(report, indent=2) + "\n"
    if args.report:
        destination = args.report if args.report.is_absolute() else ROOT / args.report
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(serialized, encoding="utf-8")
        print(f"3B local trace report written: {destination}")
    print(f"3B local joined slice passed: {passed} model test; no live carrier or authority")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
