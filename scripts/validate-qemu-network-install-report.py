#!/usr/bin/env python3
"""Validate retained development evidence for the QEMU network installer."""
import hashlib
import json
import re
import sys
from pathlib import Path


def fail(message: str) -> None:
    raise SystemExit(message)


report_path = Path(sys.argv[1])
report = json.loads(report_path.read_text(encoding="utf-8"))
if report.get("schema") != "ozmaos-qemu-network-install-report/1":
    fail("unexpected network-install report schema")
result = report.get("result")
if result not in ("passed", "blocked"):
    fail("result must be passed or blocked")
if report.get("evidence_level") != ("guest-tested" if result == "passed" else "attempted"):
    fail("evidence level does not match result")

hash_items = (
    "firmware_code",
    "firmware_vars_template",
    "test_certificate",
    "kernel",
    "installer_uki",
    "systemd_boot_source",
    "source_uki_a",
    "source_uki_b",
    "target_disk_expected",
    "target_disk_installed",
    "installed_file_listing",
    "runner_script",
    "report_validator",
    "documentation",
)
for key in hash_items:
    item = report.get(key, {})
    path = Path(item.get("path", ""))
    if not path.is_file():
        fail(f"missing retained {key}: {path}")
    data = path.read_bytes()
    if item.get("bytes") != len(data) or item.get("sha256") != hashlib.sha256(data).hexdigest():
        fail(f"{key} size/digest mismatch")

for phase_key in ("installer_phase", "local_boot_phase"):
    phase = report.get(phase_key, {})
    item = phase.get("log", {})
    path = Path(item.get("path", ""))
    if not path.is_file():
        fail(f"missing {phase_key} log: {path}")
    data = path.read_bytes()
    if item.get("bytes") != len(data) or item.get("sha256") != hashlib.sha256(data).hexdigest():
        fail(f"{phase_key} log size/digest mismatch")
retained_logs = {}
for key in ("dhcp_log", "http_server_log", "http_access_log"):
    item = report.get(key, {})
    path = Path(item.get("path", ""))
    if not path.is_file():
        fail(f"missing {key}: {path}")
    data = path.read_bytes()
    if item.get("bytes") != len(data) or item.get("sha256") != hashlib.sha256(data).hexdigest():
        fail(f"{key} size/digest mismatch")
    retained_logs[key] = data.decode("utf-8", errors="replace")

network = report.get("network", {})
access_log_rows = []
for line in retained_logs["http_access_log"].splitlines():
    try:
        access_log_rows.append(json.loads(line))
    except json.JSONDecodeError as error:
        fail(f"invalid HTTP access-log row: {error}")
access = network.get("http_requests", [])
if access != access_log_rows:
    fail("reported HTTP request rows do not match the retained access log")
complete_get = any(
    item.get("method") == "GET"
    and item.get("status") == 200
    and item.get("bytes") == report.get("installer_uki", {}).get("bytes")
    for item in access
)
if network.get("complete_installer_get") is not complete_get:
    fail("complete installer fetch marker does not match HTTP log rows")

# DHCP must show that the URI was offered to the UEFI HTTPClient, not only
# that PXE/DHCP activity occurred. Match the URI option to the same DHCP
# transaction that identified the HTTPClient.
dhcp_log = retained_logs["dhcp_log"]
httpclient_ids = {
    match.group(1)
    for line in dhcp_log.splitlines()
    if (match := re.search(r"\b(\d+)\s+vendor class: HTTPClient:", line))
}
uri_transactions = []
for line in dhcp_log.splitlines():
    match = re.search(
        r"\b(\d+)\s+sent size:\s*\d+\s+option:\s*67\s+bootfile-name\s+(https?://\S+)",
        line,
    )
    if match:
        uri_transactions.append((match.group(1), match.group(2)))
uri_advertised = any(
    transaction_id in httpclient_ids
    and uri.startswith("http://192.0.2.1:")
    and uri.endswith("/installer-network.efi")
    for transaction_id, uri in uri_transactions
)
httpclient_observed = bool(httpclient_ids)
if network.get("httpclient_dhcp_observed") is not httpclient_observed:
    fail("HTTPClient marker does not match retained DHCP log")
if network.get("boot_uri_advertised") is not uri_advertised:
    fail("boot URI marker does not match option 67 offered to HTTPClient")
if result == "passed":
    if network.get("httpclient_dhcp_observed") is not True or network.get("boot_uri_advertised") is not True:
        fail("passed report requires HTTPClient DHCP and advertised URI evidence")
    if not complete_get:
        fail("passed report requires a complete installer UKI GET")
    if network.get("target_disk_initially_zeroed") is not True:
        fail("passed report must record that the target started empty")
    if network.get("target_disk_attached_to_installer") is not True:
        fail("runner configuration must attach the target disk during install")
    if network.get("nic_attached_during_local_boot") is not False:
        fail("runner configuration must disconnect the NIC for local boot")
    if report.get("expected_disk_sha256") != report.get("installed_disk_sha256"):
        fail("installed target digest differs from expected disk image")
    for source_key, installed_key in (
        ("source_uki_a_sha256", "installed_uki_a_sha256"),
        ("source_uki_b_sha256", "installed_uki_b_sha256"),
    ):
        if report.get(source_key) != report.get(installed_key):
            fail(f"installed UKI digest differs: {source_key}")
    for key in ("installed_uki_a", "installed_uki_b"):
        item = report.get(key) or {}
        path = Path(item.get("path", ""))
        if not path.is_file():
            fail(f"missing extracted installed UKI: {path}")
        data = path.read_bytes()
        if item.get("bytes") != len(data) or item.get("sha256") != hashlib.sha256(data).hexdigest():
            fail(f"{key} size/digest mismatch")
    installer = report.get("installer_phase", {})
    local = report.get("local_boot_phase", {})
    installer_log = Path(installer.get("log", {}).get("path", "")).read_text(errors="replace")
    local_log = Path(local.get("log", {}).get("path", "")).read_text(errors="replace")
    if installer.get("empty_target_marker_observed") is not True or installer.get("write_verify_marker_observed") is not True:
        fail("installer log does not prove empty-target write and verification")
    if local.get("secureboot_marker_observed") is not True or local.get("selected_a_marker_observed") is not True:
        fail("local boot log does not prove Secure Boot and selected A")
    if "install-target=empty" not in installer_log or "install-result=written-and-verified" not in installer_log:
        fail("installer log does not contain the required write/verification markers")
    if "secureboot-state=1" not in local_log or "network-install-selected-slot=a" not in local_log:
        fail("local boot log does not contain the Secure Boot and A-selection markers")
    if local.get("qemu_exit_status") != 124:
        fail("local boot must retain the expected observation timeout")
    if installer.get("qemu_exit_status") != 0:
        fail("installer QEMU must exit cleanly after the install guest powers off")
    if not all(report.get("limitations")):
        fail("passed evidence must retain explicit limitations")
if result == "blocked" and not report.get("failure_reasons"):
    fail("blocked report requires failure reasons")

print(f"valid QEMU network-install report ({result})")
