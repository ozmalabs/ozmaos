#!/usr/bin/env python3
"""Compile the concrete Core and host SDK targets named by the family matrix.

This is a partial development conformance runner. It also writes down every
family that has only a planning declaration, or whose pinned draft contract
has no local executable artifact, instead of treating a pin as a build pass.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "docs/build-families/matrix.json"
MUSL = "x86_64-unknown-linux-musl"
WINDOWS = "x86_64-pc-windows-msvc"
APPLE = "aarch64-apple-darwin"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(label: str, command: list[str]) -> dict[str, object]:
    print(f"== {label}: {' '.join(command)} ==", flush=True)
    result = subprocess.run(
        command, cwd=ROOT, text=True, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, check=False,
    )
    if result.stdout:
        print(result.stdout, end="" if result.stdout.endswith("\n") else "\n")
    record: dict[str, object] = {
        "label": label,
        "command": command,
        "exit_code": result.returncode,
        "result": "passed" if result.returncode == 0 else "failed",
        "output_sha256": hashlib.sha256(result.stdout.encode()).hexdigest(),
    }
    if result.returncode:
        raise RuntimeError(f"{label} failed with exit code {result.returncode}")
    return record


def family_records(matrix: dict[str, object]) -> list[dict[str, object]]:
    records = []
    for family in matrix["families"]:
        target = family["target"].split(";")[0].strip()
        contracts = family["sdk_contracts"]
        fs = next(contract for contract in contracts if contract["id"] == "org.ozma.fs")
        if family["id"] == "family-host-windows":
            artifact, build = "ozmaos-sdk-c-abi", WINDOWS
            relationship = "host SDK crate cross-compiled"
            missing = []
        elif family["id"] == "family-host-macos":
            artifact, build = "ozmaos-sdk-c-abi", APPLE
            relationship = "host SDK crate cross-compiled"
            missing = []
        elif family["kind"] == "core-image" and target == MUSL:
            artifact, build = "ozmad", MUSL
            relationship = "Core artifact cross-compiled; it does not depend on ozmaos-sdk-c-abi"
            missing = ["family SDK consumer linkage is not implemented"]
        else:
            artifact, build = None, None
            relationship = "planning declaration only; no family artifact/build mapping"
            missing = ["family artifact and build mapping are not implemented"]
        if fs["source"].startswith("https://"):
            missing.append("pinned org.ozma.fs draft is an external prose contract with no local executable SDK artifact")
        records.append({
            "family_id": family["id"],
            "kind": family["kind"],
            "declared_target": family["target"],
            "build_target": build,
            "artifact": artifact,
            "sdk_contracts": contracts,
            "artifact_relationship": relationship,
            "concrete_compile_check": "passed" if build else "not_available",
            "missing": missing,
        })
    return records


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="write the JSON report")
    args = parser.parse_args()

    matrix = json.loads(MATRIX.read_text(encoding="utf-8"))
    checks = [run(
        "family declaration and SDK pin validation",
        [sys.executable, "scripts/validate-build-family-matrix.py"],
    )]
    # This script installs the declared cross targets before compiling the
    # concrete SDK crate. Inputs are Rust sources and matrix pins only.
    checks.append(run(
        "Windows/macOS host SDK cross-target compilation",
        ["bash", "scripts/check-c-abi-cross-targets.sh"],
    ))
    checks.append(run(
        "Core x86_64 musl artifact compile",
        ["bash", "-lc", f"rustup target add {MUSL} && cargo check -p ozmad --target {MUSL}"],
    ))

    families = family_records(matrix)
    report = {
        "report_version": 1,
        "classification": "partial-family-sdk-build-conformance-development",
        "overall": "partial",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "rustc": subprocess.run(["rustc", "--version"], cwd=ROOT, text=True, capture_output=True).stdout.strip(),
            "cargo": subprocess.run(["cargo", "--version"], cwd=ROOT, text=True, capture_output=True).stdout.strip(),
        },
        "inputs": {
            "docs/build-families/matrix.json": digest(MATRIX),
            "sdk/c-abi/include/ozmaos_sdk.h": digest(ROOT / "sdk/c-abi/include/ozmaos_sdk.h"),
            "sdk/c-abi/Cargo.toml": digest(ROOT / "sdk/c-abi/Cargo.toml"),
            "core/ozmad/Cargo.toml": digest(ROOT / "core/ozmad/Cargo.toml"),
            "scripts/check-c-abi-cross-targets.sh": digest(ROOT / "scripts/check-c-abi-cross-targets.sh"),
            "scripts/run-family-sdk-conformance.py": digest(ROOT / "scripts/run-family-sdk-conformance.py"),
        },
        "checks": checks,
        "families": families,
        "limitations": [
            "The host SDK targets compile the shared C ABI crate; this does not make each family a qualified SDK consumer.",
            "The Core artifact compiles for x86_64 musl but does not depend on the host SDK crate; runtime SDK integration remains open.",
            "The matrix pins org.ozma.fs to upstream draft prose revision 292e4c2, with no local executable Rust/C artifact to compile.",
            "Hypervisor, desktop, TV, dashboard, and vendor-agent families lack concrete package/build mappings; their declarations remain plans.",
            "Compilation and draft pins do not establish runtime behavior, production authorization, transport security, or family qualification.",
        ],
    }
    if args.report:
        path = args.report if args.report.is_absolute() else ROOT / args.report
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"family SDK build-conformance report written: {path}")
    concrete = sum(family["concrete_compile_check"] == "passed" for family in families)
    print(f"partial family SDK build conformance: {len(checks)} checks passed; {concrete}/{len(families)} family mappings have a concrete compile check")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, StopIteration) as error:
        raise SystemExit(str(error)) from error
