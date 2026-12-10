#!/usr/bin/env python3
"""Validate the retained evidence shape for the development HTTP Boot probe."""
import hashlib
import base64
import argparse
import json
import re
import subprocess
from pathlib import Path


def fail(message: str) -> None:
    raise SystemExit(message)


def historical_entry_for(report_path: Path, report: dict, enabled: bool) -> dict | None:
    if not enabled:
        return None
    report_sha256 = hashlib.sha256(report_path.read_bytes()).hexdigest()
    registry_path = Path(__file__).resolve().parent / "httpboot-historical-provenance.json"
    if not registry_path.is_file():
        fail("historical provenance registry is missing")
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    if set(registry) != {"schema", "reports"} or registry.get("schema") != "ozmaos-httpboot-historical-provenance/1":
        fail("historical provenance registry has an unexpected schema")
    entries = registry.get("reports")
    if not isinstance(entries, dict):
        fail("historical provenance registry reports must be an object")
    entry = entries.get(report_sha256)
    if entry is None:
        return None
    if set(entry) != {"source_revision", "runner_script", "report_validator", "supplemental_artifacts"}:
        fail("historical registry entry fields differ from the closed schema")
    if report.get("source_revision") != entry["source_revision"]:
        fail("historical report source_revision does not match the reviewed registry")
    root = Path(__file__).resolve().parent.parent
    for key in ("runner_script", "report_validator"):
        recorded = report.get(key)
        expected = entry[key]
        if not isinstance(recorded, dict) or set(expected) != {
            "path", "bytes", "sha256", "snapshot", "snapshot_commit"
        }:
            fail(f"historical {key} provenance fields differ from the closed registry schema")
        if {name: recorded.get(name) for name in ("path", "bytes", "sha256")} != {
            name: expected[name] for name in ("path", "bytes", "sha256")
        }:
            fail(f"historical {key} provenance tuple does not match the reviewed registry")
        snapshot = Path(expected["snapshot"])
        if snapshot.is_absolute() or ".." in snapshot.parts or not snapshot.parts:
            fail(f"historical {key} snapshot path must stay inside the repository")
        snapshot_path = root / snapshot
        if not snapshot_path.is_file():
            fail(f"historical {key} source snapshot is missing: {snapshot}")
        data = snapshot_path.read_bytes()
        if len(data) != expected["bytes"] or hashlib.sha256(data).hexdigest() != expected["sha256"]:
            fail(f"historical {key} source snapshot does not match the recorded provenance")
        if not re.fullmatch(r"[0-9a-f]{40}", str(expected["snapshot_commit"])):
            fail(f"historical {key} snapshot commit is malformed")
    supplemental = entry["supplemental_artifacts"]
    if not isinstance(supplemental, dict):
        fail("historical supplemental artifact fields differ from the closed schema")
    if set(supplemental) == {"http_server_log"}:
        server_log = supplemental["http_server_log"]
        if not isinstance(server_log, dict) or set(server_log) != {"path", "bytes", "sha256"}:
            fail("historical HTTP server log binding differs from the closed schema")
        if server_log["path"] != "http-server.log" or not isinstance(server_log["bytes"], int) or server_log["bytes"] < 0:
            fail("historical HTTP server log binding is invalid")
        if not re.fullmatch(r"[0-9a-f]{64}", str(server_log["sha256"])):
            fail("historical HTTP server log digest is malformed")
    elif set(supplemental) != set() or report.get("expected_outcome") != "server-unavailable" or report.get("http_access_requests"):
        fail("an unrecorded historical HTTP server log is allowed only for a no-server probe")
    return entry


argument_parser = argparse.ArgumentParser(description=__doc__)
argument_parser.add_argument(
    "--allow-historical",
    action="store_true",
    help="accept only exact report/source tuples in the checked-in historical registry",
)
argument_parser.add_argument("report", type=Path)
arguments = argument_parser.parse_args()
report_path = arguments.report
report = json.loads(report_path.read_text(encoding="utf-8"))
historical_entry = historical_entry_for(report_path, report, arguments.allow_historical)
if report.get("schema") != "ozmaos-qemu-uefi-httpboot-report/1":
    fail("unexpected HTTP Boot report schema")
result = report.get("result")
if result not in ("passed", "blocked"):
    fail("HTTP Boot report result must be passed or blocked")
expected = report.get("expected_outcome", "boot")
if expected not in ("boot", "firmware-reject", "wrong-signer", "unsigned", "wrong-ca", "wrong-hostname", "wrong-redirect", "server-unavailable", "malformed", "oversized", "truncated"):
    fail("unexpected expected_outcome")
expected_evidence_level = "attempted" if result != "passed" else ("guest-tested" if report.get("guest_markers") else ("firmware-observed" if expected in ("wrong-ca", "wrong-hostname", "wrong-redirect", "server-unavailable", "malformed", "oversized", "truncated") else "guest-tested"))
if report.get("evidence_level") != expected_evidence_level:
    fail("evidence level does not match report result and expected outcome")
expected_rejection_kind = {"firmware-reject": "tampered", "wrong-signer": "wrong-signer", "unsigned": "unsigned", "wrong-ca": "wrong-ca", "malformed": "malformed-image"}.get(expected)
if report.get("rejection_kind") != expected_rejection_kind:
    fail("rejection_kind does not match expected_outcome")
if report.get("network", {}).get("local_disk_attached") is not False:
    fail("HTTP Boot report must explicitly record no local disk")
mode = report.get("network", {}).get("mode")
scheme = report.get("network", {}).get("boot_url", "").split(":", 1)[0]
if scheme not in ("http", "https") or mode != f"qemu-tap-dnsmasq-{scheme}":
    fail("unexpected network mode or boot URL scheme")
if report.get("network", {}).get("dhcp_option") not in ("67 Bootfile-Name carrying an HTTP URI", "67 Bootfile-Name carrying a URI"):
    fail("report must identify DHCP Bootfile-Name URI provisioning")
if report.get("network", {}).get("http_boot_client_class") != "HTTPClient":
    fail("report must identify the UEFI HTTP Boot DHCP client class")
access_log_path = Path(report.get("http_access_log", {}).get("path", ""))
if not access_log_path.is_file():
    fail(f"missing retained HTTP access log: {access_log_path}")
try:
    access_rows = [json.loads(line) for line in access_log_path.read_text(encoding="utf-8").splitlines() if line]
except (json.JSONDecodeError, UnicodeDecodeError) as error:
    fail(f"HTTP access log is not valid JSON Lines: {error}")
if access_rows != report.get("http_access_requests"):
    fail("reported HTTP access requests do not match the retained access log")
dhcp_log_path = Path(report.get("dhcp_log", {}).get("path", ""))
if not dhcp_log_path.is_file():
    fail(f"missing retained DHCP log: {dhcp_log_path}")
dhcp_transactions: dict[str, list[str]] = {}
for line in dhcp_log_path.read_text(encoding="utf-8", errors="replace").splitlines():
    match = re.search(r"dnsmasq-dhcp\[\d+\]:\s+(\d+)\s+(.*)$", line)
    if match:
        dhcp_transactions.setdefault(match.group(1), []).append(match.group(2))
http_client_transactions = {
    transaction
    for transaction, messages in dhcp_transactions.items()
    if any(re.search(r"vendor class:\s*HTTPClient:", message) for message in messages)
}
advertised_transactions = {
    transaction
    for transaction in http_client_transactions
    if any(
        re.search(r"option:\s*67\s+bootfile-name\s+(\S+)", message)
        and re.search(r"option:\s*67\s+bootfile-name\s+(\S+)", message).group(1)
        == report.get("network", {}).get("boot_url")
        for message in dhcp_transactions[transaction]
    )
}
derived_httpboot_client = bool(http_client_transactions)
derived_uri_advertised = bool(advertised_transactions)
network = report.get("network", {})
selected_slot = report.get("selected_slot", network.get("selected_slot", "A"))
if selected_slot not in ("A", "B", "recovery"):
    fail("selected_slot must be A, B, or recovery")
expected_route = f"/{selected_slot}.efi"
if network.get("selected_slot", selected_slot) != selected_slot or network.get("uki_route", expected_route) != expected_route:
    fail("report slot and UKI route bindings do not match")
if network.get("boot_url", "").split("?", 1)[0].endswith(expected_route) is False:
    fail("advertised boot URL does not identify the selected UKI route")
if selected_slot != "A" and report.get("uki_source") == "supplied":
    fail("a supplied single UKI cannot claim a B or recovery slot")
for field, observed, message in (
    ("httpboot_client_observed", derived_httpboot_client,
     "HTTPClient observation field does not match the retained DHCP log"),
    ("boot_uri_advertised", derived_uri_advertised,
     "advertised URI field is not supported by a matching HTTPClient DHCP transaction"),
):
    recorded = network.get(field)
    if recorded is None:
        if historical_entry is None:
            fail(f"current HTTP Boot reports must record {field}")
        if observed is not True:
            fail(f"historical DHCP log does not prove {field}")
    elif recorded is not observed:
        fail(message)
if result == "passed" and expected == "boot" and report.get("guest_markers") != ["secureboot-state=1", f"ozmaos-secureboot-selected-slot={selected_slot}"]:
    fail("passed reports require Secure Boot and the selected-slot guest marker")
if result == "passed" and expected in ("firmware-reject", "wrong-signer", "unsigned", "wrong-ca", "server-unavailable", "malformed", "oversized", "truncated") and report.get("guest_markers"):
    fail("passed firmware-rejection reports cannot contain guest markers")
uki_bytes = report.get("uki", {}).get("bytes")
complete_fetch = any(
    item.get("method") == "GET"
    and item.get("path", "").split("?", 1)[0] == expected_route
    and item.get("status") == 200
    and item.get("bytes") == uki_bytes
    and (expected not in ("malformed", "oversized", "truncated") or item.get("bytes_sent") == item.get("content_length") == uki_bytes)
    for item in report.get("http_access_requests", [])
)
if result == "passed" and expected not in ("wrong-ca", "wrong-hostname", "wrong-redirect", "server-unavailable", "oversized", "truncated") and not complete_fetch:
    fail("passed reports require a complete HTTP fetch of the UKI")
complete_head = any(
    item.get("method") == "HEAD"
    and item.get("path", "").split("?", 1)[0] == expected_route
    and item.get("status") == 200
    and item.get("bytes") == uki_bytes
    for item in report.get("http_access_requests", [])
)
if result == "passed" and expected not in ("wrong-ca", "wrong-hostname", "wrong-redirect", "server-unavailable", "oversized") and not complete_head:
    fail("passed reports require a successful HTTP HEAD response before download")
if report.get("uki_source") == "prebuilt-slot-set":
    inputs = report.get("slot_input_artifacts")
    if not isinstance(inputs, dict) or set(inputs) != {"A", "B", "recovery"}:
        fail("prebuilt slot-set reports must bind all three input UKIs")
    for name, item in inputs.items():
        input_path = Path(item.get("path", ""))
        if not input_path.is_file():
            fail(f"missing prebuilt {name} UKI: {input_path}")
        input_data = input_path.read_bytes()
        if item.get("bytes") != len(input_data) or item.get("sha256") != hashlib.sha256(input_data).hexdigest():
            fail(f"prebuilt {name} UKI digest/size mismatch")
    selected_input = inputs[selected_slot]
    if selected_input.get("sha256") != report.get("uki", {}).get("sha256"):
        fail("selected prebuilt slot UKI does not match the retained fetched UKI")
elif report.get("slot_input_artifacts") is not None:
    fail("slot_input_artifacts are allowed only for a prebuilt slot set")
if historical_entry is None:
    if report.get("selected_slot") != selected_slot or network.get("selected_slot") != selected_slot:
        fail("current reports must bind selected_slot at both report and network levels")
    if network.get("uki_route") != expected_route:
        fail("current reports must bind the slot-specific UKI route")
    if complete_fetch:
        fetched = next(item for item in report.get("http_access_requests", [])
                       if item.get("method") == "GET"
                       and item.get("path", "").split("?", 1)[0] == expected_route
                       and item.get("status") == 200
                       and item.get("bytes") == uki_bytes)
        if fetched.get("sha256") != report.get("uki", {}).get("sha256"):
            fail("fetched UKI digest does not match retained selected UKI")
        if network.get("fetched_uki_sha256") != fetched.get("sha256"):
            fail("network fetched UKI digest does not match the retained HTTP response")
    elif network.get("fetched_uki_sha256") is not None:
        fail("report claims a UKI digest without a complete selected-route fetch")
if result == "blocked" and complete_fetch and expected != "malformed":
    fail("blocked report cannot contain a complete HTTP fetch of the UKI")
if result == "blocked" and not report.get("failure_reasons"):
    fail("blocked reports require explicit failure reasons")
if result == "passed" and report.get("failure_reasons"):
    fail("passed reports cannot contain failure reasons")
if result == "passed" and expected == "server-unavailable" and (complete_fetch or report.get("guest_markers")):
    fail("server-unavailable reports must show no complete fetch or guest start")
if result == "passed" and expected == "server-unavailable":
    network = report.get("network", {})
    if network.get("httpboot_client_observed") is not True or network.get("boot_uri_advertised") is not True:
        fail("server-unavailable reports must prove an HTTPClient request and advertised boot URI")
if result == "passed" and expected == "wrong-ca":
    network = report.get("network", {})
    if report.get("qemu_exit_status") != 124:
        fail("wrong-CA report requires the full firmware observation timeout")
    if report.get("http_access_requests"):
        fail("wrong-CA report must show that the server received no HTTP request")
    if network.get("httpboot_client_observed") is not True or network.get("boot_uri_advertised") is not True:
        fail("wrong-CA report must prove an HTTPClient request and advertised HTTPS boot URI")
    if report.get("secureboot_rejection_observed"):
        fail("wrong-CA report cannot classify TLS failure as a Secure Boot signature rejection")
    if not any("no explicit tls policy reason" in item.lower() for item in report.get("limitations", [])):
        fail("wrong-CA report must state that firmware emitted no explicit TLS policy reason")
if result == "passed" and expected in ("wrong-hostname", "wrong-redirect"):
    network = report.get("network", {})
    if report.get("qemu_exit_status") != 124:
        fail(f"{expected} report requires the full firmware observation timeout")
    if network.get("httpboot_client_observed") is not True or network.get("boot_uri_advertised") is not True:
        fail(f"{expected} report must prove an HTTPClient request and advertised HTTPS boot URI")
    if network.get("tls_policy_probe") != expected:
        fail(f"{expected} report must identify its TLS policy probe type")
    if len(report.get("guest_markers", [])) not in (0, 2):
        fail(f"{expected} report cannot contain a partial guest marker set")
    if not report.get("tls_trusted_ca_certificate"):
        fail(f"{expected} report must bind the trusted test CA certificate")
    if not any("no explicit tls policy reason" in item.lower() or "does not qualify general redirect policy" in item.lower() for item in report.get("limitations", [])):
        fail(f"{expected} report must state the limits of its TLS policy observation")
if result == "passed" and expected == "wrong-hostname":
    if network.get("hostname_probe_server_requests_absent") is not (not report.get("http_access_requests")):
        fail("hostname probe no-request field does not match the retained access log")
    if report.get("secureboot_rejection_observed"):
        fail("hostname probe cannot label a TLS failure as a Secure Boot signature rejection")
    if not any("does not match the advertised ip" in item.lower() for item in report.get("limitations", [])):
        fail("hostname probe must identify the verified SAN/IP mismatch")
if result == "passed" and expected == "wrong-redirect":
    redirects = [item for item in report.get("http_access_requests", []) if item.get("path", "").split("?", 1)[0] == expected_route and item.get("status") == 302]
    targets = [item for item in report.get("http_access_requests", []) if item.get("path", "").split("?", 1)[0] == "/redirected.efi"]
    if not redirects or network.get("redirect_response_observed") is not True:
        fail("redirect probe must bind the server's initial 302 response")
    if report.get("redirect_target_requests") != targets or network.get("redirect_target_requested") is not bool(targets):
        fail("redirect target request fields do not match the retained access log")
    target_fetch = any(item.get("method") == "GET" and item.get("status") == 200 and item.get("bytes") == report.get("uki", {}).get("bytes") for item in targets)
    if report.get("redirect_target_fetched") is not target_fetch:
        fail("redirect target fetch field does not match the retained access log")
    if targets and any(not item.get("host", "").startswith("redirect.test:") for item in targets):
        fail("redirect target requests must bind the cross-host redirect authority")
    if not network.get("redirect_target_uri", "").startswith("https://redirect.test:"):
        fail("redirect probe must identify its HTTPS cross-host target")
if expected == "server-unavailable" and not any(term in " ".join(report.get("limitations", [])).lower() for term in ("server unavailable", "server is unavailable")):
    fail("server-unavailable report must limit its offline claim")
claim = report.get("claim", "").lower()
limits = " ".join(report.get("limitations", [])).lower()
if scheme == "http" and ("http" not in claim or "https" not in limits):
    fail("HTTP-only claim or limitations omit transport scope")
if scheme == "https" and ("https" not in claim or "local test ca" not in limits):
    fail("HTTPS claim or limitations omit test CA scope")
if "installation" not in limits:
    fail("claim or limitations omit required HTTP-only scope")
if result == "passed" and "uki" not in claim:
    fail("passed claim must identify the signed UKI")
for key in ("kernel", "uki"):
    item = report.get(key, {})
    path = Path(item.get("path", ""))
    if not path.is_file():
        fail(f"missing retained {key} artifact: {path}")
    data = path.read_bytes()
    if item.get("bytes") != len(data) or item.get("sha256") != hashlib.sha256(data).hexdigest():
        fail(f"{key} artifact digest/size mismatch")
if expected in ("firmware-reject", "wrong-signer", "unsigned"):
    if not report.get("signed_uki") or report.get("secureboot_rejection_observed") is not True:
        fail("firmware-rejection report must bind a signed UKI and observed rejection")
    signed_item = report["signed_uki"]
    signed_path = Path(signed_item.get("path", ""))
    if not signed_path.is_file():
        fail(f"missing retained signed_uki artifact: {signed_path}")
    signed_data = signed_path.read_bytes()
    if signed_item.get("bytes") != len(signed_data) or signed_item.get("sha256") != hashlib.sha256(signed_data).hexdigest():
        fail("signed_uki artifact digest/size mismatch")
    if expected == "firmware-reject":
        if report.get("tamper_offset") is None:
            fail("tampered-image report must bind a tamper offset")
        if signed_item.get("sha256") == report.get("uki", {}).get("sha256"):
            fail("tampered-image report must distinguish signed source from transmitted UKI")
    elif expected == "unsigned":
        if report.get("tamper_offset") is not None or report.get("wrong_signer_certificate"):
            fail("unsigned-image report cannot claim tampering or a wrong signer")
        if signed_item.get("sha256") == report.get("uki", {}).get("sha256"):
            fail("unsigned-image report must distinguish signed source from transmitted UKI")
        unsigned_path = Path(report.get("uki", {}).get("path", ""))
        signature_check = subprocess.run(
            ["sbverify", "--list", str(unsigned_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        if signature_check.returncode != 0 or "No signature table present" not in signature_check.stdout:
            fail("transmitted unsigned UKI still has a PE signature")
        firmware_cert = Path(report.get("firmware", {}).get("test_certificate", {}).get("path", ""))
        trusted_check = subprocess.run(
            ["sbverify", "--cert", str(firmware_cert), str(signed_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        if trusted_check.returncode != 0:
            fail("retained source UKI does not verify with the firmware test certificate")
    else:
        if report.get("tamper_offset") is not None:
            fail("wrong-signer report cannot record a byte tamper")
        signer = report.get("wrong_signer_certificate", {})
        signer_path = Path(signer.get("path", ""))
        if not signer_path.is_file():
            fail(f"missing retained wrong-signer certificate: {signer_path}")
        signer_data = signer_path.read_bytes()
        if signer.get("bytes") != len(signer_data) or signer.get("sha256") != hashlib.sha256(signer_data).hexdigest():
            fail("wrong-signer certificate digest/size mismatch")
        if signer.get("sha256") == report.get("firmware", {}).get("test_certificate", {}).get("sha256"):
            fail("wrong-signer certificate must differ from the firmware test certificate")
elif expected in ("malformed", "oversized", "truncated"):
    signed_item = report.get("signed_uki", {})
    signed_path = Path(signed_item.get("path", ""))
    if not signed_path.is_file():
        fail("wire-case report must retain the original signed UKI")
    signed_data = signed_path.read_bytes()
    if signed_item.get("bytes") != len(signed_data) or signed_item.get("sha256") != hashlib.sha256(signed_data).hexdigest():
        fail("wire-case signed source digest/size mismatch")
    cert_path = Path(report.get("firmware", {}).get("test_certificate", {}).get("path", ""))
    verified = subprocess.run(["sbverify", "--cert", str(cert_path), str(signed_path)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if verified.returncode != 0:
        fail("wire-case source UKI does not verify against the firmware test certificate")
    wire = report.get("wire_transfer")
    required_wire_fields = {"mode", "source_signed_uki", "served_uki", "request_methods", "head_content_lengths", "get_content_lengths", "get_bytes_sent", "complete_get_observed", "configured_oversized_content_length", "configured_truncated_prefix_bytes"}
    if not isinstance(wire, dict) or set(wire) != required_wire_fields or wire.get("mode") != expected:
        fail("wire-case transfer report does not match its closed schema")
    for label, item in (("source_signed_uki", signed_item), ("served_uki", report.get("uki", {}))):
        path = Path(wire[label].get("path", ""))
        data = path.read_bytes() if path.is_file() else b""
        if not path.is_file() or wire[label] != item or item.get("bytes") != len(data) or item.get("sha256") != hashlib.sha256(data).hexdigest():
            fail(f"wire-case {label} artifact binding is invalid")
    selected_rows = [item for item in report.get("http_access_requests", []) if item.get("path", "").split("?", 1)[0] == expected_route]
    selected_head = [item for item in selected_rows if item.get("method") == "HEAD"]
    selected_get = [item for item in selected_rows if item.get("method") == "GET"]
    if wire["request_methods"] != [item.get("method") for item in selected_rows] or wire["head_content_lengths"] != [item.get("content_length") for item in selected_head] or wire["get_content_lengths"] != [item.get("content_length") for item in selected_get] or wire["get_bytes_sent"] != [item.get("bytes_sent") for item in selected_get]:
        fail("wire-case request accounting does not match retained HTTP access log")
    if any(not isinstance(item.get("content_length"), int) or not isinstance(item.get("bytes_sent"), int) or item["bytes_sent"] < 0 or item["content_length"] < item["bytes_sent"] for item in selected_rows):
        fail("wire-case response byte accounting is invalid")
    if wire["complete_get_observed"] is not any(item.get("status") == 200 and item["bytes_sent"] == item["content_length"] for item in selected_get):
        fail("wire-case complete GET field does not match observed body transfer")
    if expected == "malformed":
        if Path(report["uki"]["path"]).read_bytes() != b"OZMA-MALFORMED-UKI\n":
            fail("malformed-image report must bind the exact malformed payload")
        if result == "passed" and (not complete_fetch or report.get("guest_markers")):
            fail("malformed-image report must bind the exact malformed payload, complete download, and no guest")
    elif expected == "oversized":
        if wire["configured_oversized_content_length"] != 4294967296:
            fail("oversized report must bind the 4 GiB configured length")
        if result == "passed" and (not any(item.get("status") == 200 and item.get("content_length") == 4294967296 for item in selected_head) or selected_get or report.get("guest_markers")):
            fail("oversized report must bind the 4 GiB HEAD and absence of body request/guest")
        if report.get("network", {}).get("fetched_uki_sha256") is not None:
            fail("oversized report cannot claim a fetched UKI digest")
    else:
        if not isinstance(wire["configured_truncated_prefix_bytes"], int) or wire["configured_truncated_prefix_bytes"] <= 0:
            fail("truncated report must bind a positive configured prefix length")
        if result == "passed" and (not any(item.get("status") == 200 and 0 < item.get("bytes_sent", 0) < item.get("content_length", 0) for item in selected_get) or report.get("guest_markers")):
            fail("truncated report must bind a partial response and no guest")
        if report.get("network", {}).get("fetched_uki_sha256") is not None:
            fail("truncated report cannot claim a fetched UKI digest")
else:
    if report.get("tamper_offset") is not None or report.get("secureboot_rejection_observed") or report.get("wrong_signer_certificate"):
        fail("normal boot report cannot claim tampering or Secure Boot rejection")
for key in ("code", "vars_template", "test_certificate"):
    item = report.get("firmware", {}).get(key, {})
    path = Path(item.get("path", ""))
    if not path.is_file():
        fail(f"missing retained OVMF input: {path}")
    data = path.read_bytes()
    if item.get("bytes") != len(data) or item.get("sha256") != hashlib.sha256(data).hexdigest():
        fail(f"OVMF {key} digest/size mismatch")
for key in ("tls_server_certificate", "tls_firmware_ca_database"):
    item = report.get(key)
    if scheme == "https" and not item:
        fail(f"HTTPS report requires {key}")
    if item:
        path = Path(item.get("path", ""))
        if not path.is_file():
            fail(f"missing retained {key}: {path}")
        data = path.read_bytes()
        if item.get("bytes") != len(data) or item.get("sha256") != hashlib.sha256(data).hexdigest():
            fail(f"{key} digest/size mismatch")
for key in ("tls_trusted_ca_certificate", "tls_redirect_server_certificate"):
    item = report.get(key)
    required = (expected == "wrong-hostname" and key == "tls_trusted_ca_certificate") or (expected == "wrong-redirect" and key in ("tls_trusted_ca_certificate", "tls_redirect_server_certificate"))
    if required and not item:
        fail(f"{expected} report requires {key}")
    if item:
        path = Path(item.get("path", ""))
        if not path.is_file():
            fail(f"missing retained {key}: {path}")
        data = path.read_bytes()
        if item.get("bytes") != len(data) or item.get("sha256") != hashlib.sha256(data).hexdigest():
            fail(f"{key} digest/size mismatch")
if expected in ("wrong-hostname", "wrong-redirect"):
    trusted_ca = Path(report["tls_trusted_ca_certificate"]["path"])
    server_cert = Path(report["tls_server_certificate"]["path"])
    ca_database = Path(report["tls_firmware_ca_database"]["path"]).read_bytes()
    x509_guid = bytes.fromhex("a159c0a5e494a74a87b5ab155c2bf072")
    if len(ca_database) < 44 or ca_database[:16] != x509_guid:
        fail("TLS policy probe firmware CA database must contain an EFI X.509 signature list")
    list_size = int.from_bytes(ca_database[16:20], "little")
    header_size = int.from_bytes(ca_database[20:24], "little")
    signature_size = int.from_bytes(ca_database[24:28], "little")
    if list_size != len(ca_database) or header_size != 0 or signature_size != len(ca_database) - 28 or signature_size < 16:
        fail("TLS policy probe EFI X.509 signature list has invalid lengths")
    ca_der = base64.b64decode("".join(line.strip() for line in trusted_ca.read_text(encoding="ascii").splitlines() if not line.startswith("-----")), validate=True)
    if ca_database[44:] != ca_der:
        fail("trusted CA certificate does not match the firmware CA database")
    chain_check = subprocess.run(["openssl", "verify", "-CAfile", str(trusted_ca), str(server_cert)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if chain_check.returncode != 0:
        fail("TLS policy probe's server certificate does not chain to the trusted test CA")
    if expected == "wrong-hostname":
        ip_check = subprocess.run(["openssl", "verify", "-CAfile", str(trusted_ca), "-verify_ip", "192.0.2.1", str(server_cert)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if ip_check.returncode == 0:
            fail("hostname-mismatch certificate unexpectedly matches the advertised IP address")
    if expected == "wrong-redirect":
        redirect_cert = Path(report["tls_redirect_server_certificate"]["path"])
        target_chain = subprocess.run(["openssl", "verify", "-CAfile", str(trusted_ca), str(redirect_cert)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        target_host = subprocess.run(["openssl", "verify", "-CAfile", str(trusted_ca), "-verify_hostname", "redirect.test", str(redirect_cert)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if target_chain.returncode != 0 or target_host.returncode != 0:
            fail("redirect target certificate must chain to the trusted CA and match redirect.test")
if expected == "wrong-ca":
    item = report.get("tls_untrusted_ca_certificate", {})
    path = Path(item.get("path", ""))
    if not path.is_file():
        fail(f"missing retained untrusted TLS CA certificate: {path}")
    if path.parent != Path(report.get("output_dir", "")):
        fail("untrusted TLS CA certificate must be retained in the report output directory")
    data = path.read_bytes()
    if item.get("bytes") != len(data) or item.get("sha256") != hashlib.sha256(data).hexdigest():
        fail("untrusted TLS CA certificate digest/size mismatch")
    ca_database = Path(report.get("tls_firmware_ca_database", {}).get("path", "")).read_bytes()
    x509_guid = bytes.fromhex("a159c0a5e494a74a87b5ab155c2bf072")
    if len(ca_database) < 44 or ca_database[:16] != x509_guid:
        fail("wrong-CA firmware database must contain an EFI X.509 signature list")
    list_size = int.from_bytes(ca_database[16:20], "little")
    header_size = int.from_bytes(ca_database[20:24], "little")
    signature_size = int.from_bytes(ca_database[24:28], "little")
    if list_size != len(ca_database) or header_size != 0 or signature_size != len(ca_database) - 28 or signature_size < 16:
        fail("wrong-CA EFI X.509 signature list has invalid lengths")
    pem_lines = [line.strip() for line in data.decode("ascii").splitlines() if not line.startswith("-----")]
    pem_der = base64.b64decode("".join(pem_lines), validate=True)
    if ca_database[44:] != pem_der:
        fail("untrusted CA certificate is not the certificate in the firmware CA database")
    server_cert = Path(report.get("tls_server_certificate", {}).get("path", ""))
    verified = subprocess.run(["openssl", "verify", "-CAfile", str(path), str(server_cert)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if verified.returncode == 0:
        fail("wrong-CA certificate unexpectedly trusts the HTTPS server certificate")
historical_source_mismatch = False
for key in ("runner_script", "report_validator"):
    item = report.get(key, {})
    path = Path(item.get("path", ""))
    matches_current = False
    if path.is_file():
        data = path.read_bytes()
        matches_current = item.get("bytes") == len(data) and item.get("sha256") == hashlib.sha256(data).hexdigest()
    if not matches_current:
        if historical_entry is None:
            if not path.is_file():
                fail(f"missing retained {key}: {path}")
            fail(f"{key} digest/size mismatch")
        historical_source_mismatch = True
for key in ("qemu_log", "http_access_log", "dhcp_log", "secureboot_local_log", "http_server_log"):
    item = report.get(key, {})
    if key == "http_server_log" and not item and historical_entry is not None:
        supplemental = historical_entry["supplemental_artifacts"]
        if not supplemental:
            if expected != "server-unavailable" or report.get("http_access_requests"):
                fail("historical probe cannot omit the HTTP server log")
            continue
        item = supplemental["http_server_log"]
        item = {
            **item,
            "path": str(Path(report.get("output_dir", "")) / item["path"]),
        }
    path = Path(item.get("path", ""))
    if not path.is_file():
        fail(f"missing retained {key}: {path}")
    data = path.read_bytes()
    if item.get("bytes") != len(data) or item.get("sha256") != hashlib.sha256(data).hexdigest():
        fail(f"{key} digest/size mismatch")
    if not data and not (key == "http_access_log" and (result == "blocked" or expected in ("wrong-ca", "wrong-hostname", "server-unavailable")) or key == "http_server_log"):
        fail(f"empty retained {key}")
    if key == "qemu_log":
        pxe_attempted = b">>Start PXE over IPv4." in data
        if report.get("network", {}).get("pxe_boot_attempted") is not pxe_attempted:
            fail("PXE fallback attempt field does not match the retained firmware log")
        rejection_logged = b"Security Violation" in data or b"Access Denied" in data
        if report.get("secureboot_rejection_observed") is not rejection_logged:
            fail("Secure Boot rejection field does not match retained firmware log")
if historical_entry is None:
    qemu_log_path = Path(report.get("qemu_log", {}).get("path", ""))
    qemu_log_text = qemu_log_path.read_text(encoding="utf-8", errors="replace")
    expected_markers = [marker for marker in ("secureboot-state=1", f"ozmaos-secureboot-selected-slot={selected_slot}") if marker in qemu_log_text]
    if report.get("guest_markers") != expected_markers:
        fail("guest markers do not match the retained QEMU log and selected slot")
if result == "blocked":
    if report.get("guest_markers"):
        fail("blocked report must not contain guest success markers")
    if report.get("qemu_exit_status") is None:
        fail("blocked report must retain the QEMU exit status")
if historical_entry is not None and historical_source_mismatch:
    commits = ", ".join(sorted({
        historical_entry[key]["snapshot_commit"]
        for key in ("runner_script", "report_validator")
    }))
    print(
        "historical provenance accepted with --allow-historical: exact source bytes were recovered "
        f"from commit(s) {commits}; report source_revision {report.get('source_revision')} differs "
        "from at least one snapshot commit; current semantic and artifact checks passed"
    )
print(f"valid QEMU UEFI HTTP Boot report ({result})")
