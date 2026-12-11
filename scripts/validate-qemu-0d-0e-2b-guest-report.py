#!/usr/bin/env python3
"""Validate file closure, scope labels, and guest assertions for 0D/0E/2B."""
import hashlib
import json
import pathlib
import sys

MARKERS = (
    "guest-marker=mapping-bootstrap-synthetic-channel-ready",
    "guest-marker=mapping-bootstrap-wrong-binding-denied",
    "guest-marker=signed-test-evidence-appraised-claim-emitted",
    "guest-marker=forced-kernel-unavailable-empty-no-fallback",
    "guest-marker=forced-kernel-wrong-binding-denied-zero-effects",
    "guest-marker=broker-status-read-backend-unavailable-empty-no-provider-fallback",
    "guest-marker=runtime-forced-handler-adapter-fail-closed",
    "guest-result=passed qualification=none",
)
IMPLEMENTATION_SOURCES = (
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

def fail(message):
    raise SystemExit(f"invalid 0D/0E/2B guest report: {message}")

def check_record(base, record, label):
    if not isinstance(record, dict) or not isinstance(record.get("path"), str):
        fail(f"missing {label} record")
    path = (base / record["path"]).resolve()
    try:
        path.relative_to(base.resolve())
    except ValueError:
        fail(f"{label} escapes report bundle")
    if not path.is_file():
        fail(f"missing {label} file")
    data = path.read_bytes()
    if len(data) != record.get("size_bytes") or hashlib.sha256(data).hexdigest() != record.get("sha256"):
        fail(f"{label} size/hash mismatch")
    return path

def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: validate-qemu-0d-0e-2b-guest-report.py REPORT.json")
    report_path = pathlib.Path(sys.argv[1]).resolve()
    report = json.loads(report_path.read_text())
    if report.get("report_version") != 1 or report.get("result") != "passed":
        fail("unsupported report version or non-passing result")
    if report.get("classification") != "development-qemu-0d-0e-2b-guest-probe" or report.get("qualification") != "none":
        fail("development-only classification or qualification=none missing")
    base = report_path.parent
    for field in ("runner", "report_writer", "report_validator", "helper_source"):
        check_record(base, report.get("source", {}).get(field), field)
    source_records = report.get("source", {}).get("implementation_sources")
    if not isinstance(source_records, dict) or set(source_records) != set(IMPLEMENTATION_SOURCES):
        fail("implementation source closure is incomplete")
    for name in IMPLEMENTATION_SOURCES:
        check_record(base, source_records[name], f"implementation source {name}")
    for field in ("kernel", "qemu"):
        check_record(base, report.get("environment", {}).get(field), field)
    for name, record in report.get("artifacts", {}).items():
        check_record(base, record, name)
    log = check_record(base, report["artifacts"].get("guest.qemu.log"), "guest log").read_text(errors="replace")
    if any(marker not in log for marker in MARKERS):
        fail("guest log is missing a required probe marker")
    if "guest-result=failed" in log:
        fail("guest reported a failed probe")
    if len(report.get("phase_results", [])) != 3 or any(p.get("result") != "passed" for p in report["phase_results"]):
        fail("all three bounded phases must be marked passed")
    forced_scope = report["phase_results"][2].get("scope", "")
    if "serve_one wire request" not in forced_scope or "BrokerServices StatusRead dispatch" not in forced_scope or "RuntimeContext forced-handler adapter" not in forced_scope:
        fail("2B probe scope does not identify broker wire and composed service dispatch")
    limitations = " ".join(report.get("limitations", [] )).lower()
    for phrase in ("synthetic", "authenticated listener", "authenticated carrier", "independent", "does not pass or qualify 2b"):
        if phrase not in limitations:
            fail(f"missing required limitation: {phrase}")
    print(f"valid 0D/0E/2B guest report: {report_path}")

if __name__ == "__main__":
    main()
