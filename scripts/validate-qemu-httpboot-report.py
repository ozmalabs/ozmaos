#!/usr/bin/env python3
"""Validate the retained evidence shape for the development HTTP Boot probe."""
import hashlib
import base64
import json
import subprocess
import sys
from pathlib import Path


def fail(message: str) -> None:
    raise SystemExit(message)


report_path = Path(sys.argv[1])
report = json.loads(report_path.read_text(encoding="utf-8"))
if report.get("schema") != "ozmaos-qemu-uefi-httpboot-report/1":
    fail("unexpected HTTP Boot report schema")
result = report.get("result")
if result not in ("passed", "blocked"):
    fail("HTTP Boot report result must be passed or blocked")
expected = report.get("expected_outcome", "boot")
if expected not in ("boot", "firmware-reject", "wrong-signer", "wrong-ca", "server-unavailable"):
    fail("unexpected expected_outcome")
expected_evidence_level = "firmware-observed" if result == "passed" and expected in ("wrong-ca", "server-unavailable") else ("guest-tested" if result == "passed" else "attempted")
if report.get("evidence_level") != expected_evidence_level:
    fail("evidence level does not match report result and expected outcome")
expected_rejection_kind = {"firmware-reject": "tampered", "wrong-signer": "wrong-signer", "wrong-ca": "wrong-ca"}.get(expected)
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
if result == "passed" and expected == "boot" and report.get("guest_markers") != ["secureboot-state=1", "ozmaos-secureboot-selected-slot=A"]:
    fail("passed reports require Secure Boot and selected-slot guest markers")
if result == "passed" and expected in ("firmware-reject", "wrong-signer", "wrong-ca", "server-unavailable") and report.get("guest_markers"):
    fail("passed firmware-rejection reports cannot contain guest markers")
uki_bytes = report.get("uki", {}).get("bytes")
complete_fetch = any(
    item.get("path") == "/A.efi"
    and item.get("status") == 200
    and item.get("bytes") == uki_bytes
    for item in report.get("http_access_requests", [])
)
if result == "passed" and expected not in ("wrong-ca", "server-unavailable") and not complete_fetch:
    fail("passed reports require a complete HTTP fetch of the UKI")
complete_head = any(
    item.get("method") == "HEAD"
    and item.get("path") == "/A.efi"
    and item.get("status") == 200
    and item.get("bytes") == uki_bytes
    for item in report.get("http_access_requests", [])
)
if result == "passed" and expected not in ("wrong-ca", "server-unavailable") and not complete_head:
    fail("passed reports require a successful HTTP HEAD response before download")
if result == "blocked" and complete_fetch:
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
if expected in ("firmware-reject", "wrong-signer"):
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
for key in ("runner_script", "report_validator"):
    item = report.get(key, {})
    path = Path(item.get("path", ""))
    if not path.is_file():
        fail(f"missing retained {key}: {path}")
    data = path.read_bytes()
    if item.get("bytes") != len(data) or item.get("sha256") != hashlib.sha256(data).hexdigest():
        fail(f"{key} digest/size mismatch")
for key in ("qemu_log", "http_access_log", "dhcp_log", "secureboot_local_log"):
    item = report.get(key, {})
    path = Path(item.get("path", ""))
    if not path.is_file():
        fail(f"missing retained {key}: {path}")
    data = path.read_bytes()
    if item.get("bytes") != len(data) or item.get("sha256") != hashlib.sha256(data).hexdigest():
        fail(f"{key} digest/size mismatch")
    if not data and not (key == "http_access_log" and (result == "blocked" or expected in ("wrong-ca", "server-unavailable"))):
        fail(f"empty retained {key}")
    if key == "qemu_log":
        pxe_attempted = b">>Start PXE over IPv4." in data
        if report.get("network", {}).get("pxe_boot_attempted") is not pxe_attempted:
            fail("PXE fallback attempt field does not match the retained firmware log")
        rejection_logged = b"Security Violation" in data or b"Access Denied" in data
        if report.get("secureboot_rejection_observed") is not rejection_logged:
            fail("Secure Boot rejection field does not match retained firmware log")
if result == "blocked":
    if report.get("guest_markers"):
        fail("blocked report must not contain guest success markers")
    if report.get("qemu_exit_status") is None:
        fail("blocked report must retain the QEMU exit status")
print(f"valid QEMU UEFI HTTP Boot report ({result})")
