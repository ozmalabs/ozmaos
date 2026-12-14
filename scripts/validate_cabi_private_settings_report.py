#!/usr/bin/env python3
"""Validate the closed development C ABI private-settings QEMU report."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from scripts.dashboard_portable_manifest import (
    DASHBOARD_QEMU_ALLOWED_OPERATIONS,
    dashboard_session_manifest,
    load_json,
    validate_required_capability_operations,
)


def expected_dashboard_signed_manifest() -> dict[str, object]:
    """Use the canonical portable-to-runtime conversion for the signed app."""
    manifest = load_json(PROJECT_ROOT / "apps/core-dashboard-cli/app-manifest.json")
    deployment = load_json(PROJECT_ROOT / "apps/core-dashboard-cli/deployment-v1.json")
    try:
        return dashboard_session_manifest(manifest, deployment)
    except (KeyError, TypeError) as error:
        raise ValueError(f"pinned Dashboard app/deployment sources are invalid: {error}") from error


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def bundle_file(root: Path, relative: str, label: str) -> Path:
    path = Path(relative)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError(f"artifact escapes report directory: {label}")
    candidate = root
    for part in path.parts:
        candidate = candidate / part
        if candidate.is_symlink():
            raise ValueError(f"symlink in bundle path: {label}")
    resolved = candidate.resolve(strict=True)
    try:
        resolved.relative_to(root)
    except ValueError as error:
        raise ValueError(f"artifact escapes report directory: {label}") from error
    if not resolved.is_file():
        raise ValueError(f"artifact is missing or changed: {label}")
    return resolved


def validate(report_path: Path) -> None:
    report_path = report_path.resolve()
    root = report_path.parent
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"cannot read report: {error}") from error
    if report.get("report_version") != 1:
        raise ValueError("unsupported report version")
    if report.get("classification") != "development-only" or report.get("qualification") != "none":
        raise ValueError("report must remain development-only and unqualified")
    if report.get("result") != "passed":
        raise ValueError("QEMU app run did not pass")

    settings = report.get("c_abi_settings", {})
    expected = {
        "app_id": "org.ozmaos.qemu-cabi-settings",
        "namespace": "org.ozmaos.qemu-cabi-settings.private",
        "put_get_readback": True,
        "exact_receipt_replay": True,
        "lost_reply_replay": {
            "request_id": "303530dfb64de20b5901fbfb3ceb65cd481dc6d2c1787bb9eae5124f5b61b1e5",
            "first_reply_deliberately_unread": True,
            "replay_receipt_revision": 1,
            "readback_unchanged": True,
        },
        "caller_namespace_override_denied": True,
        "status_only_app_settings_denied": True,
        "continuity_authorization": {
            "root_policy_enabled": True,
            "root_policy_owner_uid": 0,
            "root_policy_mode": "0600",
            "settings_app_catalog_opt_in": True,
            "main_app_catalog_opt_in": False,
            "peer_app_catalog_opt_in": False,
            "status_app_catalog_opt_in": False,
            "manifest_capability": "org.ozma.app.settings.private",
        },
    }
    if any(settings.get(key) != value for key, value in expected.items()):
        raise ValueError("C ABI private-settings claims are missing or changed")

    artifacts = settings.get("artifacts")
    required_artifacts = {
        "settings_client_source", "status_client_source", "sdk_header",
        "sdk_static_library", "settings_app", "status_app",
        "settings_envelope", "settings_manifest", "status_envelope",
        "status_manifest", "apps_catalog",
        "settings_continuity_policy",
    }
    if not isinstance(artifacts, dict) or set(artifacts) != required_artifacts:
        raise ValueError("C ABI report artifact set is incomplete or unexpected")
    for name, record in artifacts.items():
        if not isinstance(record, dict) or set(record) != {"path", "sha256"}:
            raise ValueError(f"invalid artifact record: {name}")
        artifact_path = bundle_file(root, record["path"], name)
        if sha256(artifact_path) != record["sha256"]:
            raise ValueError(f"artifact is missing or changed: {name}")

    policy = json.loads((root / artifacts["settings_continuity_policy"]["path"]).read_text())
    if policy != {"format": 1, "settings_instance_continuity": True}:
        raise ValueError("root-owned settings continuity policy must explicitly enable continuity")
    catalog = json.loads((root / artifacts["apps_catalog"]["path"]).read_text())
    entries = {entry.get("app_id"): entry for entry in catalog.get("apps", [])}
    continuity = {
        "org.ozmaos.qemu-cabi-settings": True,
        "org.ozmaos.qemu-broker-e2e": False,
        "org.ozmaos.qemu-broker-e2e-peer": False,
        "org.ozmaos.qemu-cabi-status": False,
        "org.ozma.core-dashboard-cli": False,
    }
    for app_id, authorized in continuity.items():
        entry = entries.get(app_id, {})
        if entry.get("settings", {}).get("instance_continuity_authorized", False) is not authorized:
            raise ValueError(f"unexpected settings continuity catalog authorization: {app_id}")
    envelope_path = root / artifacts["settings_envelope"]["path"]
    envelope = json.loads(envelope_path.read_text())
    manifest = json.loads(bytes(envelope["manifest_bytes"]).decode("utf-8"))
    required = manifest.get("required_capabilities", [])
    binding = settings.get("signed_manifest_binding", {})
    if (manifest.get("app_id") != "org.ozmaos.qemu-cabi-settings"
            or "org.ozma.app.settings.private" not in required):
        raise ValueError("signed settings manifest lacks private-settings capability")
    if binding != {
        "app_id": manifest["app_id"],
        "envelope_sha256": artifacts["settings_envelope"]["sha256"],
        "required_capabilities": required,
    }:
        raise ValueError("report signed manifest binding does not match retained envelope")

    dashboard = report.get("dashboard_cli", {})
    dashboard_expected = {
        "app_id": "org.ozma.core-dashboard-cli",
        "settings_namespace": "org.ozma.core-dashboard-cli.private",
        "status_profile": "org.ozma.indicators/1",
        "operations": {"status_read": 30, "settings_get": 5},
        "max_response_bytes": 4096,
        "missing_setting_is_optional": True,
    }
    if any(dashboard.get(key) != value for key, value in dashboard_expected.items()):
        raise ValueError("dashboard CLI report must retain existing operations and bounds")
    dashboard_artifacts = dashboard.get("artifacts")
    required_dashboard_artifacts = {
        "client_source", "wrapper_source", "sdk_header", "sdk_static_library",
        "app", "manifest", "envelope", "apps_catalog",
    }
    if not isinstance(dashboard_artifacts, dict) or set(dashboard_artifacts) != required_dashboard_artifacts:
        raise ValueError("dashboard CLI report artifact set is incomplete or unexpected")
    for name, record in dashboard_artifacts.items():
        if not isinstance(record, dict) or set(record) != {"path", "sha256"}:
            raise ValueError(f"invalid dashboard CLI artifact record: {name}")
        artifact_path = bundle_file(root, record["path"], f"dashboard CLI {name}")
        if sha256(artifact_path) != record["sha256"]:
            raise ValueError(f"dashboard CLI artifact is missing or changed: {name}")

    dashboard_envelope_path = root / dashboard_artifacts["envelope"]["path"]
    dashboard_envelope = json.loads(dashboard_envelope_path.read_text())
    dashboard_manifest = json.loads(bytes(dashboard_envelope["manifest_bytes"]).decode("utf-8"))
    expected_manifest = expected_dashboard_signed_manifest()
    expected_capabilities = expected_manifest["required_capabilities"]
    if dashboard_manifest != expected_manifest:
        raise ValueError("dashboard CLI signed manifest grants unexpected capabilities or scope")
    try:
        validate_required_capability_operations(dashboard_manifest)
    except ValueError as error:
        raise ValueError(f"dashboard CLI required capability lacks catalog operation: {error}") from error
    dashboard_manifest_path = root / dashboard_artifacts["manifest"]["path"]
    if json.loads(dashboard_manifest_path.read_text()) != dashboard_manifest:
        raise ValueError("dashboard CLI source manifest differs from signed manifest")
    dashboard_binding = dashboard.get("signed_manifest_binding", {})
    if dashboard_binding != {
        "app_id": dashboard_manifest["app_id"],
        "envelope_sha256": dashboard_artifacts["envelope"]["sha256"],
        "required_capabilities": expected_capabilities,
    }:
        raise ValueError("dashboard CLI signed manifest binding is inconsistent")
    dashboard_catalog = json.loads(
        (root / dashboard_artifacts["apps_catalog"]["path"]).read_text()
    )
    dashboard_entry = next(
        (entry for entry in dashboard_catalog.get("apps", [])
         if entry.get("app_id") == "org.ozma.core-dashboard-cli"),
        None,
    )
    dashboard_app = dashboard_artifacts["app"]
    if dashboard_entry is None or dashboard_entry.get("executable") != "/bin/ozmaos-dashboard-cli":
        raise ValueError("dashboard CLI app is absent from the signed-app catalog")
    if dashboard_entry.get("allowed_operations") != DASHBOARD_QEMU_ALLOWED_OPERATIONS:
        raise ValueError("dashboard CLI catalog operations differ from required capability grants")
    if dashboard_entry.get("manifest") != dashboard_envelope:
        raise ValueError("dashboard CLI catalog envelope differs from retained envelope")
    catalog_digest = dashboard_entry.get("executable_sha256")
    if isinstance(catalog_digest, str):
        catalog_digest_hex = catalog_digest
    elif isinstance(catalog_digest, list) and all(
        isinstance(byte, int) and 0 <= byte <= 255 for byte in catalog_digest
    ):
        catalog_digest_hex = "".join(f"{byte:02x}" for byte in catalog_digest)
    else:
        catalog_digest_hex = ""
    if catalog_digest_hex != dashboard_app["sha256"]:
        raise ValueError("dashboard CLI catalog executable digest does not match app")
    if dashboard_entry.get("settings", {}).get("namespace") != dashboard_expected["settings_namespace"]:
        raise ValueError("dashboard CLI catalog namespace does not match signed manifest")
    if dashboard_entry.get("settings", {}).get("instance_continuity_authorized", False):
        raise ValueError("dashboard CLI unexpectedly enables settings continuity")

    inputs = report.get("inputs", {})
    settings_app = artifacts["settings_app"]
    status_app = artifacts["status_app"]
    if inputs.get("c_abi_settings_app_sha256") != settings_app["sha256"]:
        raise ValueError("settings app input digest does not match retained app")
    if inputs.get("c_abi_status_app_sha256") != status_app["sha256"]:
        raise ValueError("status app input digest does not match retained app")
    if inputs.get("dashboard_cli_app_sha256") != dashboard_app["sha256"]:
        raise ValueError("dashboard CLI input digest does not match retained app")
    guest_log = report.get("guest_log", {})
    guest_log_path = bundle_file(root, guest_log.get("path", ""), "guest_log")
    if sha256(guest_log_path) != guest_log.get("sha256"):
        raise ValueError("guest log is missing or changed")
    log = guest_log_path.read_text(encoding="utf-8", errors="replace")
    markers = [
        "ozmaos-cabi-settings: scoped put/get, lost-reply replay request_id=303530dfb64de20b5901fbfb3ceb65cd481dc6d2c1787bb9eae5124f5b61b1e5 first_reply_unread=true replay_receipt_revision=1 readback_unchanged=true, exact receipt replay, and namespace override denial passed",
    ]
    forced_status = report.get("forced_kernel_status", {})
    negative = forced_status.get("negative_case")
    mapping_ready = forced_status.get("mapping_bootstrap", {}) if negative is None else {}
    if mapping_ready:
        descriptor = mapping_ready.get("sdk_descriptor", {})
        expected_path = (
            "signed app operation 31 -> OFFER/SELECT/CONFIRM/READY with a synthetic broker-session responder -> "
            "shared READY gate -> operation 30 -> DevelopmentKernelQuicStatusSource -> candidate QUIC status peer; "
            "no carrier negotiation"
        )
        if (
            forced_status.get("runtime_path") != expected_path
            or mapping_ready.get("operation") != 31
            or mapping_ready.get("records") != ["OFFER", "SELECT", "CONFIRM", "READY"]
            or mapping_ready.get("ready_reached") is not True
            or mapping_ready.get("status_read_operation") != 30
            or mapping_ready.get("status_delivered_after_ready") is not True
            or mapping_ready.get("channel") != "synthetic responder over the signed app's actual broker session"
            or mapping_ready.get("carrier_negotiation") is not False
            or descriptor.get("path") != "status-mapping-descriptor-v1.json"
            or descriptor.get("sha256") != "b78f7dc40b6d5ee98f3bf57a29e9760c2cac2bd55e0d8b4c7353aad8d0f108b4"
            or "synthetic broker responder exchanges control records; no real carrier negotiation was exercised" not in forced_status.get("limitations", [])
        ):
            raise ValueError("mapping READY report omits or overstates synthetic control-exchange evidence")
        descriptor_path = bundle_file(root, descriptor["path"], "SDK status mapping descriptor")
        if sha256(descriptor_path) != descriptor["sha256"]:
            raise ValueError("retained SDK status mapping descriptor digest changed")
        markers.extend((
            "ozmaos-app-e2e: mapping READY and StatusRead, settings, OzmaFS and FS7 checks passed",
            f"ozmaos-2b-mapping-protocol descriptor_sha256={descriptor['sha256']} records=OFFER,SELECT,CONFIRM,READY ready=true synthetic_responder=true",
            "ozmaos-2b-mapping-ready synthetic_responder=READY status_read=delivered carrier_negotiation=none",
            "ozmaos-2b-app-status-delivered profile=org.ozma.indicators/1 generation=7 sequence=19",
        ))
        sequence_markers = markers[-3:]
        positions = [log.find(marker) for marker in sequence_markers]
        if any(position < 0 for position in positions) or positions != sorted(positions):
            raise ValueError("mapping READY and subsequent StatusRead guest markers are out of order")
        peer_log_path = bundle_file(root, "2b-status-peer-qemu.log", "peer_log")
        peer_log = peer_log_path.read_text(encoding="utf-8", errors="replace")
        if (
            sha256(peer_log_path) != forced_status.get("peer_log_sha256")
            or "status_peer_handshake=passed request_index=1" not in peer_log
            or "status_peer_request_validated=passed request_index=1" not in peer_log
            or "status_peer_response_sent=passed request_index=1" not in peer_log
        ):
            raise ValueError("mapping READY status peer delivery evidence is incomplete")
        auth_artifacts = mapping_ready.get("authorization_artifacts")
        if not isinstance(auth_artifacts, dict) or set(auth_artifacts) != {
            "signed_app_manifest", "signed_app_envelope", "app_catalog",
        }:
            raise ValueError("mapping READY authorization artifacts are incomplete")
        loaded = {}
        for name, record in auth_artifacts.items():
            path = bundle_file(root, record.get("path", ""), name)
            if sha256(path) != record.get("sha256"):
                raise ValueError(f"mapping READY authorization artifact changed: {name}")
            loaded[name] = path
        app_manifest = json.loads(loaded["signed_app_manifest"].read_text(encoding="utf-8"))
        envelope = json.loads(loaded["signed_app_envelope"].read_text(encoding="utf-8"))
        envelope_manifest = json.loads(bytes(envelope["manifest_bytes"]).decode("utf-8"))
        catalog = json.loads(loaded["app_catalog"].read_text(encoding="utf-8"))
        app_entry = next((entry for entry in catalog.get("apps", []) if entry.get("app_id") == "org.ozmaos.qemu-broker-e2e"), None)
        if (
            envelope_manifest != app_manifest
            or "org.ozma.mapping.bootstrap" not in app_manifest.get("required_capabilities", [])
            or app_entry is None
            or "mapping_bootstrap" not in app_entry.get("allowed_operations", [])
            or "status_read" not in app_entry.get("allowed_operations", [])
            or app_entry.get("manifest") != envelope
        ):
            raise ValueError("signed app catalog did not authorize mapping and subsequent status operations")
    if negative is None and not mapping_ready:
        markers.extend((
            "ozmaos-cabi-status: operation 30 passed and ungranted private-settings read denied",
            "ozmaos-dashboard-cli: signed client read status and optional private setting through operations 30/5; response bounds passed",
        ))
        if forced_status:
            peer_log_path = bundle_file(root, "2b-status-peer-qemu.log", "peer_log")
            peer_log = peer_log_path.read_text(encoding="utf-8", errors="replace")
            if (
                sha256(peer_log_path) != forced_status.get("peer_log_sha256")
                or "status_peer_handshake=passed request_index=1" not in peer_log
                or "status_peer_request_validated=passed request_index=1" not in peer_log
                or "status_peer_response_sent=passed request_index=3" not in peer_log
            ):
                raise ValueError("ordinary signed-app StatusRead peer evidence must cover three authorized requests")
    elif negative is not None:
        case = negative.get("case")
        fault = negative.get("expected_typed_fault")
        expected_cases = {
            "unauthorized-profile": ("denied", "no_connection", "broker_profile_authorization"),
            "unauthorized-subscription": ("denied", "no_connection", "session_capability_authorization"),
            "unavailable-kernel": ("backend_unavailable", "no_connection", "authenticated_source_unavailable"),
            "mapping-no-common-profile": ("denied", "no_connection", "mapping_peer_no_common_profile_before_ready"),
            "wrong-pin": ("backend_unavailable", "connection_attempted_no_status_stream", "authenticated_lease"),
            "wrong-identity": ("denied", "authenticated_handshake_no_status_stream", "authenticated_lease"),
            "revoked-pin": ("backend_unavailable", "authenticated_handshake_no_status_stream", "authenticated_lease"),
            "stale-policy": ("backend_unavailable", "authenticated_handshake_no_status_stream", "authenticated_lease"),
        }
        expected = expected_cases.get(case)
        if (expected is None
                or fault != expected[0]
                or negative.get("peer_expectation") != expected[1]
                or negative.get("failure_stage") != expected[2]
                or negative.get("network_ping_readiness") not in ("passed", "not_observed")
                or (case not in {"unauthorized-profile", "unauthorized-subscription"} and negative.get("network_ping_readiness") != "passed")
                or negative.get("payload_delivered") is not False
                or negative.get("fallback_provider_accessed") is not False):
            raise ValueError("negative forced-kernel status evidence is incomplete")
        markers.append(f"ozmaos-2b-app-status-denied case={case} fault={fault} payload=none")
        if case == "unavailable-kernel":
            if forced_status.get("runtime_path") != (
                "app Unix broker request -> catalog/session authorization -> "
                "ForcedKernelStatusBrokerService -> UnavailableKernelQuicStatusSource"
            ):
                raise ValueError("unavailable-kernel report did not select the unavailable forced source")
            peer_log_path = bundle_file(root, "2b-status-peer-qemu.log", "peer_log")
            if (sha256(peer_log_path) != forced_status.get("peer_log_sha256")
                    or "status_peer_no_connection=passed" not in peer_log_path.read_text(encoding="utf-8", errors="replace")):
                raise ValueError("unavailable-kernel peer observed a connection or its log changed")
            test_stub = forced_status.get("helper_test_stub")
            if test_stub is not None:
                if (
                    not isinstance(test_stub, dict)
                    or set(test_stub) != {"kind", "candidate_transport_used", "source", "library", "called"}
                    or test_stub.get("kind") != "link-only-unavailable-source-test-stub"
                    or test_stub.get("candidate_transport_used") is not False
                    or test_stub.get("called") is not False
                ):
                    raise ValueError("unavailable-kernel test stub must be unused and cannot claim candidate transport")
                for field in ("source", "library"):
                    record = test_stub.get(field)
                    if not isinstance(record, dict) or set(record) != {"path", "sha256"}:
                        raise ValueError(f"unavailable-kernel test stub {field} evidence is incomplete")
                    artifact_path = bundle_file(root, record["path"], f"unavailable-kernel test stub {field}")
                    if sha256(artifact_path) != record["sha256"]:
                        raise ValueError(f"unavailable-kernel test stub {field} changed")
                if "OZMA_UNAVAILABLE_QUIC_STUB_CALLED" in log:
                    raise ValueError("unavailable-kernel test stub was called")
                if "a link-only QUIC ABI test stub satisfied dynamic loading and was not called; candidate transport was not used" not in forced_status.get("limitations", []):
                    raise ValueError("unavailable-kernel test stub limitation is missing")
        if case == "mapping-no-common-profile":
            mapping = forced_status.get("mapping_bootstrap", {})
            descriptor = mapping.get("sdk_descriptor", {})
            if (
                forced_status.get("runtime_path") != (
                    "app Unix broker operation 31 -> catalog/session authorization -> "
                    "MappingBootstrapBrokerService (synthetic peer no-common-profile before READY); "
                    "operation 30 -> shared session READY gate denied before forced status source"
                )
                or mapping.get("operation") != 31
                or mapping.get("peer_response") != "NO_COMMON_PROFILE"
                or mapping.get("ready_reached") is not False
                or mapping.get("payload_activation") is not False
                or mapping.get("status_read_denied_before_source") is not True
                or "synthetic peer" not in mapping.get("channel", "")
                or descriptor.get("path") != "status-mapping-descriptor-v1.json"
                or descriptor.get("sha256") != "b78f7dc40b6d5ee98f3bf57a29e9760c2cac2bd55e0d8b4c7353aad8d0f108b4"
            ):
                raise ValueError("mapping-bootstrap report overstates or omits NO_COMMON_PROFILE evidence")
            descriptor_path = bundle_file(root, descriptor["path"], "SDK status mapping descriptor")
            if sha256(descriptor_path) != descriptor["sha256"]:
                raise ValueError("retained SDK status mapping descriptor digest changed")
            sdk_descriptor_digest = sha256(descriptor_path)
            markers.append(
                "ozmaos-2b-mapping-no-common-profile "
                f"descriptor_sha256={sdk_descriptor_digest} "
                "peer_response=NO_COMMON_PROFILE ready=false payload=none"
            )
            peer_log_path = bundle_file(root, "2b-status-peer-qemu.log", "peer_log")
            if (
                sha256(peer_log_path) != forced_status.get("peer_log_sha256")
                or "status_peer_no_connection=passed" not in peer_log_path.read_text(encoding="utf-8", errors="replace")
                or "status_peer_handshake=passed" in peer_log_path.read_text(encoding="utf-8", errors="replace")
                or "status_peer_request_validated=" in peer_log_path.read_text(encoding="utf-8", errors="replace")
            ):
                raise ValueError("mapping no-common-profile reached the status peer or peer evidence changed")
            if negative.get("requested_profile") != "org.ozma.indicators/1":
                raise ValueError("mapping no-common-profile did not request the bound status profile")
            auth_artifacts = negative.get("authorization_artifacts")
            if not isinstance(auth_artifacts, dict) or set(auth_artifacts) != {
                "signed_app_manifest", "signed_app_envelope", "app_catalog",
            }:
                raise ValueError("mapping authorization artifacts are incomplete")
            loaded = {}
            for name, record in auth_artifacts.items():
                if not isinstance(record, dict) or set(record) != {"path", "sha256"}:
                    raise ValueError(f"invalid mapping authorization artifact record: {name}")
                path = bundle_file(root, record["path"], name)
                if sha256(path) != record["sha256"]:
                    raise ValueError(f"mapping authorization artifact is missing or changed: {name}")
                loaded[name] = path
            app_manifest = json.loads(loaded["signed_app_manifest"].read_text(encoding="utf-8"))
            envelope = json.loads(loaded["signed_app_envelope"].read_text(encoding="utf-8"))
            envelope_manifest = json.loads(bytes(envelope["manifest_bytes"]).decode("utf-8"))
            catalog = json.loads(loaded["app_catalog"].read_text(encoding="utf-8"))
            app_entry = next((entry for entry in catalog.get("apps", []) if entry.get("app_id") == "org.ozmaos.qemu-broker-e2e"), None)
            if (
                envelope_manifest != app_manifest
                or "org.ozma.mapping.bootstrap" not in app_manifest.get("required_capabilities", [])
                or app_entry is None
                or "mapping_bootstrap" not in app_entry.get("allowed_operations", [])
                or app_entry.get("manifest") != envelope
            ):
                raise ValueError("signed app catalog did not authorize MappingBootstrap operation 31")
        if case == "unauthorized-subscription":
            if negative.get("requested_profile") != "org.ozma.indicators/1":
                raise ValueError("unauthorized-subscription must request the authorized profile")
            auth_artifacts = negative.get("authorization_artifacts")
            if not isinstance(auth_artifacts, dict) or set(auth_artifacts) != {
                "signed_app_manifest", "signed_app_envelope", "app_catalog",
            }:
                raise ValueError("unauthorized-subscription authorization artifacts are incomplete")
            loaded = {}
            for name, record in auth_artifacts.items():
                if not isinstance(record, dict) or set(record) != {"path", "sha256"}:
                    raise ValueError(f"invalid authorization artifact record: {name}")
                path = bundle_file(root, record["path"], name)
                if sha256(path) != record["sha256"]:
                    raise ValueError(f"authorization artifact is missing or changed: {name}")
                loaded[name] = path
            app_manifest = json.loads(loaded["signed_app_manifest"].read_text(encoding="utf-8"))
            envelope = json.loads(loaded["signed_app_envelope"].read_text(encoding="utf-8"))
            envelope_manifest = json.loads(bytes(envelope["manifest_bytes"]).decode("utf-8"))
            if (app_manifest != envelope_manifest
                    or app_manifest.get("app_id") != "org.ozmaos.qemu-broker-e2e"
                    or "org.ozma.status.read" in app_manifest.get("required_capabilities", [])):
                raise ValueError("unauthorized-subscription signed manifest still requests status capability")
            catalog = json.loads(loaded["app_catalog"].read_text(encoding="utf-8"))
            entries = {entry.get("app_id"): entry for entry in catalog.get("apps", [])}
            app_entry = entries.get("org.ozmaos.qemu-broker-e2e", {})
            if "status_read" in app_entry.get("allowed_operations", []):
                raise ValueError("unauthorized-subscription catalog still grants status_read")
            peer_log_path = bundle_file(root, "2b-status-peer-qemu.log", "peer_log")
            if (sha256(peer_log_path) != forced_status.get("peer_log_sha256")
                    or "status_peer_no_connection=passed" not in peer_log_path.read_text(encoding="utf-8", errors="replace")):
                raise ValueError("unauthorized-subscription peer observed a connection or its log changed")
            markers.append("requested_profile=org.ozma.indicators/1")
    for marker in markers:
        if marker not in log:
            raise ValueError(f"guest log is missing marker: {marker}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, help="runtime-app-broker-e2e-report.json")
    args = parser.parse_args()
    validate(args.report)
    print(f"{args.report}: valid closed development C ABI settings report; qualification=none")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ValueError as error:
        raise SystemExit(str(error)) from error
