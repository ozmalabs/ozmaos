#!/usr/bin/env python3
"""Write a closed development report for the provisional 0D/0E/2B guest probe."""
import hashlib
import json
import pathlib
import subprocess
import sys

root, out, timeout_seconds = pathlib.Path(sys.argv[1]).resolve(), pathlib.Path(sys.argv[2]).resolve(), int(sys.argv[3])

def record(path):
    data = path.read_bytes()
    try:
        name = path.resolve().relative_to(out).as_posix()
    except ValueError:
        name = str(path.resolve())
    return {"path": name, "size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}

qemu = out / "inputs/qemu-system-x86_64"
implementation_paths = (
    "core/ozmad/src/model/forced_kernel_status.rs",
    "core/ozmad/src/forced_kernel_status_broker.rs",
    "core/ozmad/src/kernel_quic_status_source.rs",
    "core/ozmad/src/broker_runtime.rs",
    "core/ozmad/src/model/mapping_bootstrap.rs",
    "core/ozmad/src/mapping_bootstrap_broker.rs",
    "core/ozmad/src/boot_integrity.rs",
    "core/ozmad/src/boot_integrity_claim.rs",
    "core/ozmad/src/broker.rs",
    "core/ozmad/src/broker_services.rs",
    "core/ozmad/src/lib.rs",
    "core/ozmad/Cargo.toml",
    "sdk/c-abi/src/unix_provider.rs",
    "sdk/c-abi/src/named_pipe_protocol.rs",
    "sdk/c-abi/contracts/broker-faults-v1.json",
    "Cargo.toml",
    "Cargo.lock",
)
report = {
    "report_version": 1,
    "classification": "development-qemu-0d-0e-2b-guest-probe",
    "evidence_level": "guest-tested",
    "qualification": "none",
    "result": "passed",
    "source": {
        "revision": subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], check=True, text=True, capture_output=True).stdout.strip(),
        "worktree_dirty": bool(subprocess.run(["git", "-C", str(root), "status", "--porcelain"], check=True, text=True, capture_output=True).stdout.strip()),
        "runner": record(out / "inputs/runner.sh"),
        "report_writer": record(out / "inputs/write-report.py"),
        "report_validator": record(out / "inputs/validate-report.py"),
        "helper_source": record(out / "inputs/helper.rs"),
        "implementation_sources": {
            name: record(out / "inputs/sources" / name) for name in implementation_paths
        },
    },
    "environment": {
        "kernel": record(out / "inputs/provisional-vmlinuz"),
        "qemu": {**record(qemu), "version": subprocess.run([str(qemu), "--version"], check=True, text=True, capture_output=True).stdout.splitlines()[0]},
        "rustc": subprocess.run(["rustc", "--version"], check=True, text=True, capture_output=True).stdout.strip(),
        "cargo": subprocess.run(["cargo", "--version"], check=True, text=True, capture_output=True).stdout.strip(),
        "timeout_seconds": timeout_seconds,
    },
    "artifacts": {name: record(out / name) for name in ("inputs/helper", "guest.initrd", "guest.qemu.log")},
    "phase_results": [
        {"phase": "0D-mapping-bootstrap", "result": "passed", "scope": "synthetic broker context and channel; capability and changed-binding denials"},
        {"phase": "0E-boot-appraisal", "result": "passed", "scope": "signed test evidence appraised and model-limited claim emitted"},
        {"phase": "2B-forced-kernel", "result": "passed", "scope": "serve_one wire request traverses composed BrokerServices StatusRead dispatch; the RuntimeContext forced-handler adapter also fails typed backend_unavailable before provider access, with no result payload/effects/provider call and no fallback; authorizer and selector wrong-binding denial remain synthetic/model-probed"},
    ],
    "limitations": [
        "Channel, caller, policy, evidence, signer, revocation, and forced-kernel metadata are synthetic test fixtures.",
        "No authenticated carrier, independent firmware/TPM measured-boot source, production authority, or kernel QUIC backend is present.",
        "The BrokerServices and RuntimeContext adapter probes use synthetic forced-mode handlers; they do not exercise an authenticated listener or a production kernel backend.",
        "The probe does not pass or qualify 2B; qualification is none.",
    ],
}
path = out / "0d-0e-2b-guest-report.json"
path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
print(f"report_path={path}")
print(f"report_sha256={hashlib.sha256(path.read_bytes()).hexdigest()}")
