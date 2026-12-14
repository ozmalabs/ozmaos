import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from scripts.validate_cabi_private_settings_report import (
    expected_dashboard_signed_manifest,
    validate,
)
from scripts.dashboard_portable_manifest import DASHBOARD_QEMU_ALLOWED_OPERATIONS


class CAbiPrivateSettingsReportTests(unittest.TestCase):
    @staticmethod
    def rewrite_dashboard_signed_manifest(report_path: Path, mutate) -> None:
        report = json.loads(report_path.read_text(encoding="utf-8"))
        artifacts = report["dashboard_cli"]["artifacts"]
        root = report_path.parent
        manifest_path = root / artifacts["manifest"]["path"]
        envelope_path = root / artifacts["envelope"]["path"]
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        mutate(manifest)
        manifest_bytes = json.dumps(manifest, separators=(",", ":")).encode()
        manifest_path.write_bytes(manifest_bytes)
        envelope = json.loads(envelope_path.read_text(encoding="utf-8"))
        envelope["manifest_bytes"] = list(manifest_bytes)
        envelope_path.write_text(json.dumps(envelope, separators=(",", ":")), encoding="utf-8")
        artifacts["manifest"]["sha256"] = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
        artifacts["envelope"]["sha256"] = hashlib.sha256(envelope_path.read_bytes()).hexdigest()
        report["dashboard_cli"]["signed_manifest_binding"]["envelope_sha256"] = artifacts["envelope"]["sha256"]
        report_path.write_text(json.dumps(report), encoding="utf-8")

    def make_bundle(self, root: Path) -> Path:
        artifact_names = {
            "settings_client_source": "inputs/unix_settings_roundtrip_client.c",
            "status_client_source": "inputs/unix_status_client.c",
            "sdk_header": "inputs/ozmaos_sdk.h",
            "sdk_static_library": "inputs/libozmaos_sdk_abi.a",
            "settings_app": "inputs/cabi-settings-app",
            "status_app": "inputs/cabi-status-app",
            "settings_envelope": "metadata/cabi-settings-envelope.json",
            "settings_manifest": "metadata/cabi-settings-manifest.json",
            "status_envelope": "metadata/cabi-status-envelope.json",
            "status_manifest": "metadata/cabi-status-manifest.json",
            "apps_catalog": "metadata/apps-v1.json",
            "settings_continuity_policy": "metadata/settings-continuity-policy.json",
        }
        artifacts = {}
        for name, relative in artifact_names.items():
            path = root / "cabi-settings" / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(name.encode())
            artifacts[name] = {
                "path": str(path.relative_to(root)),
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
        dashboard_artifact_names = {
            "client_source": "inputs/dashboard.c",
            "wrapper_source": "inputs/dashboard-cli-wrapper.rs",
            "sdk_header": "inputs/ozmaos_sdk.h",
            "sdk_static_library": "inputs/libozmaos_sdk_abi.a",
            "app": "inputs/ozmaos-dashboard-cli",
            "manifest": "metadata/dashboard-cli-manifest.json",
            "envelope": "metadata/dashboard-cli-envelope.json",
            "apps_catalog": "metadata/apps-v1.json",
        }
        dashboard_artifacts = {}
        for name, relative in dashboard_artifact_names.items():
            path = root / "dashboard-cli" / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(name.encode())
            dashboard_artifacts[name] = {
                "path": str(path.relative_to(root)),
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
        settings_manifest = {
            "manifest_version": 1,
            "app_id": "org.ozmaos.qemu-cabi-settings",
            "required_capabilities": ["org.ozma.app.settings.private"],
        }
        dashboard_manifest = expected_dashboard_signed_manifest()
        dashboard_manifest_path = root / "dashboard-cli/metadata/dashboard-cli-manifest.json"
        dashboard_manifest_path.write_text(json.dumps(dashboard_manifest, separators=(",", ":")))
        dashboard_app_path = root / dashboard_artifacts["app"]["path"]
        dashboard_envelope = {
            "manifest_bytes": list(json.dumps(dashboard_manifest, separators=(",", ":")).encode()),
            "executable_sha256": list(hashlib.sha256(dashboard_app_path.read_bytes()).digest()),
            "signer_public_key_hex": "01" * 32,
            "signature_hex": "02" * 64,
        }
        dashboard_envelope_path = root / "dashboard-cli/metadata/dashboard-cli-envelope.json"
        dashboard_envelope_path.write_text(json.dumps(dashboard_envelope, separators=(",", ":")))
        dashboard_artifacts["manifest"]["sha256"] = hashlib.sha256(dashboard_manifest_path.read_bytes()).hexdigest()
        dashboard_artifacts["envelope"]["sha256"] = hashlib.sha256(dashboard_envelope_path.read_bytes()).hexdigest()
        envelope_path = root / "cabi-settings/metadata/cabi-settings-envelope.json"
        envelope_path.write_text(json.dumps({"manifest_bytes": list(json.dumps(settings_manifest, separators=(",", ":")).encode())}))
        artifacts["settings_envelope"]["sha256"] = hashlib.sha256(envelope_path.read_bytes()).hexdigest()
        policy_path = root / "cabi-settings/metadata/settings-continuity-policy.json"
        policy_path.write_text(json.dumps({"format": 1, "settings_instance_continuity": True}))
        artifacts["settings_continuity_policy"]["sha256"] = hashlib.sha256(policy_path.read_bytes()).hexdigest()
        catalog_path = root / "cabi-settings/metadata/apps-v1.json"
        catalog_apps = [
            {"app_id": app_id, "settings": {"instance_continuity_authorized": app_id == "org.ozmaos.qemu-cabi-settings"}}
            for app_id in (
                "org.ozmaos.qemu-cabi-settings", "org.ozmaos.qemu-broker-e2e",
                "org.ozmaos.qemu-broker-e2e-peer", "org.ozmaos.qemu-cabi-status",
            )
        ]
        catalog_apps.append({
            "app_id": "org.ozma.core-dashboard-cli",
            "executable": "/bin/ozmaos-dashboard-cli",
            "executable_sha256": dashboard_envelope["executable_sha256"],
            "manifest": dashboard_envelope,
            "allowed_operations": DASHBOARD_QEMU_ALLOWED_OPERATIONS,
            "settings": {
                "namespace": "org.ozma.core-dashboard-cli.private",
                "instance_continuity_authorized": False,
            },
        })
        catalog_bytes = json.dumps({"apps": catalog_apps}, separators=(",", ":"))
        catalog_path.write_text(catalog_bytes)
        artifacts["apps_catalog"]["sha256"] = hashlib.sha256(catalog_path.read_bytes()).hexdigest()
        dashboard_catalog_path = root / dashboard_artifacts["apps_catalog"]["path"]
        dashboard_catalog_path.write_text(catalog_bytes)
        dashboard_artifacts["apps_catalog"]["sha256"] = hashlib.sha256(dashboard_catalog_path.read_bytes()).hexdigest()
        guest_log = root / "qemu-app-broker-e2e.log"
        guest_log.write_text(
            "ozmaos-cabi-settings: scoped put/get, lost-reply replay request_id=303530dfb64de20b5901fbfb3ceb65cd481dc6d2c1787bb9eae5124f5b61b1e5 first_reply_unread=true replay_receipt_revision=1 readback_unchanged=true, exact receipt replay, and namespace override denial passed\n"
            "ozmaos-cabi-status: operation 30 passed and ungranted private-settings read denied\n"
            "ozmaos-dashboard-cli: signed client read status and optional private setting through operations 30/5; response bounds passed\n",
            encoding="utf-8",
        )
        report = {
            "report_version": 1,
            "classification": "development-only",
            "qualification": "none",
            "result": "passed",
            "inputs": {
                "c_abi_settings_app_sha256": artifacts["settings_app"]["sha256"],
                "c_abi_status_app_sha256": artifacts["status_app"]["sha256"],
                "dashboard_cli_app_sha256": dashboard_artifacts["app"]["sha256"],
            },
            "c_abi_settings": {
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
                "signed_manifest_binding": {
                    "app_id": "org.ozmaos.qemu-cabi-settings",
                    "envelope_sha256": artifacts["settings_envelope"]["sha256"],
                    "required_capabilities": ["org.ozma.app.settings.private"],
                },
                "artifacts": artifacts,
            },
            "dashboard_cli": {
                "app_id": "org.ozma.core-dashboard-cli",
                "settings_namespace": "org.ozma.core-dashboard-cli.private",
                "status_profile": "org.ozma.indicators/1",
                "operations": {"status_read": 30, "settings_get": 5},
                "max_response_bytes": 4096,
                "missing_setting_is_optional": True,
                "signed_manifest_binding": {
                    "app_id": "org.ozma.core-dashboard-cli",
                    "envelope_sha256": dashboard_artifacts["envelope"]["sha256"],
                    "required_capabilities": dashboard_manifest["required_capabilities"],
                },
                "artifacts": dashboard_artifacts,
            },
            "guest_log": {
                "path": guest_log.name,
                "sha256": hashlib.sha256(guest_log.read_bytes()).hexdigest(),
            },
        }
        report_path = root / "runtime-app-broker-e2e-report.json"
        report_path.write_text(json.dumps(report), encoding="utf-8")
        return report_path

    def test_closed_report_validates_after_bundle_relocation(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            source.mkdir()
            report = self.make_bundle(source)
            relocated = Path(temp) / "relocated"
            import shutil

            shutil.copytree(source, relocated)
            validate(relocated / report.name)

    def test_artifact_mutation_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            report = self.make_bundle(root)
            (root / "cabi-settings/inputs/cabi-settings-app").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "missing or changed"):
                validate(report)

    def test_qualified_report_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            report_path = self.make_bundle(root)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            report["qualification"] = "qualified"
            report_path.write_text(json.dumps(report), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "development-only and unqualified"):
                validate(report_path)

    def test_missing_lost_reply_evidence_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            report_path = self.make_bundle(root)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            report["c_abi_settings"]["lost_reply_replay"]["first_reply_deliberately_unread"] = False
            report_path.write_text(json.dumps(report), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "claims are missing or changed"):
                validate(report_path)

    def test_dashboard_cli_cannot_add_operations(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            report_path = self.make_bundle(root)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            report["dashboard_cli"]["operations"]["ozma_fs_get"] = 24
            report_path.write_text(json.dumps(report), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "existing operations and bounds"):
                validate(report_path)

    def test_dashboard_cli_required_filesystem_capability_needs_catalog_grant(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            report_path = self.make_bundle(root)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            artifact = report["dashboard_cli"]["artifacts"]["apps_catalog"]
            catalog_path = root / artifact["path"]
            catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
            dashboard = next(
                app for app in catalog["apps"]
                if app["app_id"] == "org.ozma.core-dashboard-cli"
            )
            dashboard["allowed_operations"].remove("ozma_fs_get")
            catalog_bytes = json.dumps(catalog, separators=(",", ":")).encode()
            catalog_path.write_bytes(catalog_bytes)
            artifact["sha256"] = hashlib.sha256(catalog_bytes).hexdigest()
            report_path.write_text(json.dumps(report), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "catalog operations differ from required capability grants"):
                validate(report_path)

    def test_dashboard_cli_optional_capability_matches_pinned_sources(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            report_path = self.make_bundle(root)
            expected = expected_dashboard_signed_manifest()
            self.assertEqual(expected["log_limits"]["max_total_bytes_per_minute"], 1024)
            self.assertEqual(expected["optional_capabilities"], ["org.ozma.log.append"])
            self.assertNotIn("org.ozma.log.read", expected["optional_capabilities"])
            self.assertNotIn("org.ozma.workload.get", expected["optional_capabilities"])
            validate(report_path)

    def test_dashboard_cli_unexpected_optional_capability_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            report_path = self.make_bundle(root)
            self.rewrite_dashboard_signed_manifest(
                report_path,
                lambda manifest: manifest.__setitem__("optional_capabilities", ["org.ozma.log.read"]),
            )
            with self.assertRaisesRegex(ValueError, "unexpected capabilities or scope"):
                validate(report_path)

    def test_dashboard_cli_cannot_omit_pinned_optional_capability(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            report_path = self.make_bundle(root)
            self.rewrite_dashboard_signed_manifest(
                report_path,
                lambda manifest: manifest.__setitem__("optional_capabilities", []),
            )
            with self.assertRaisesRegex(ValueError, "unexpected capabilities or scope"):
                validate(report_path)

    def test_dashboard_cli_overbroad_log_limit_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            report_path = self.make_bundle(root)
            self.rewrite_dashboard_signed_manifest(
                report_path,
                lambda manifest: manifest["log_limits"].__setitem__(
                    "max_total_bytes_per_minute", 65536
                ),
            )
            with self.assertRaisesRegex(ValueError, "unexpected capabilities or scope"):
                validate(report_path)

    def test_dashboard_catalog_accepts_hex_executable_digest(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            report_path = self.make_bundle(root)
            catalog_path = root / "dashboard-cli/metadata/apps-v1.json"
            catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
            entry = next(app for app in catalog["apps"]
                         if app["app_id"] == "org.ozma.core-dashboard-cli")
            entry["executable_sha256"] = "".join(
                f"{byte:02x}" for byte in entry["executable_sha256"]
            )
            catalog_path.write_text(json.dumps(catalog, separators=(",", ":")), encoding="utf-8")
            report = json.loads(report_path.read_text(encoding="utf-8"))
            artifact = report["dashboard_cli"]["artifacts"]["apps_catalog"]
            artifact["sha256"] = hashlib.sha256(catalog_path.read_bytes()).hexdigest()
            report_path.write_text(json.dumps(report), encoding="utf-8")
            validate(report_path)

    def test_signed_app_mapping_no_common_profile_report_binds_descriptor_and_no_peer(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            report_path = self.make_bundle(root)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            descriptor_bytes = (
                Path(__file__).resolve().parents[1]
                / "sdk/c-abi/contracts/status-mapping-descriptor-v1.json"
            ).read_bytes()
            descriptor_path = root / "status-mapping-descriptor-v1.json"
            descriptor_path.write_bytes(descriptor_bytes)
            peer_log = root / "2b-status-peer-qemu.log"
            peer_log.write_text("status_peer_no_connection=passed\n")
            manifest = {
                "manifest_version": 1,
                "app_id": "org.ozmaos.qemu-broker-e2e",
                "required_capabilities": [
                    "org.ozma.status.read", "org.ozma.mapping.bootstrap",
                ],
            }
            manifest_path = root / "app-manifest.json"
            manifest_path.write_text(json.dumps(manifest, separators=(",", ":")))
            envelope = {
                "manifest_bytes": list(json.dumps(manifest, separators=(",", ":")).encode()),
            }
            envelope_path = root / "app-envelope.json"
            envelope_path.write_text(json.dumps(envelope, separators=(",", ":")))
            catalog = {
                "apps": [{
                    "app_id": manifest["app_id"],
                    "manifest": envelope,
                    "allowed_operations": ["mapping_bootstrap", "status_read"],
                }],
            }
            catalog_path = root / "apps-v1.json"
            catalog_path.write_text(json.dumps(catalog, separators=(",", ":")))

            def record(path: Path) -> dict[str, str]:
                return {
                    "path": str(path.relative_to(root)),
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                }

            descriptor_sha256 = hashlib.sha256(descriptor_bytes).hexdigest()
            report["forced_kernel_status"] = {
                "runtime_path": (
                    "app Unix broker operation 31 -> catalog/session authorization -> "
                    "MappingBootstrapBrokerService (synthetic peer no-common-profile before READY); "
                    "operation 30 -> shared session READY gate denied before forced status source"
                ),
                "peer_log_sha256": record(peer_log)["sha256"],
                "mapping_bootstrap": {
                    "operation": 31,
                    "peer_response": "NO_COMMON_PROFILE",
                    "ready_reached": False,
                    "payload_activation": False,
                    "sdk_descriptor": {
                        "path": descriptor_path.name,
                        "sha256": descriptor_sha256,
                    },
                    "status_read_denied_before_source": True,
                    "channel": "synthetic peer exchange through signed-app session",
                },
                "negative_case": {
                    "case": "mapping-no-common-profile",
                    "expected_typed_fault": "denied",
                    "failure_stage": "mapping_peer_no_common_profile_before_ready",
                    "payload_delivered": False,
                    "fallback_provider_accessed": False,
                    "network_ping_readiness": "passed",
                    "peer_expectation": "no_connection",
                    "requested_profile": "org.ozma.indicators/1",
                    "authorization_artifacts": {
                        "signed_app_manifest": record(manifest_path),
                        "signed_app_envelope": record(envelope_path),
                        "app_catalog": record(catalog_path),
                    },
                },
            }
            log_path = root / report["guest_log"]["path"]
            log_path.write_text(
                log_path.read_text(encoding="utf-8")
                + f"ozmaos-2b-mapping-no-common-profile descriptor_sha256={descriptor_sha256} "
                + "peer_response=NO_COMMON_PROFILE ready=false payload=none\n"
                + "ozmaos-2b-app-status-denied case=mapping-no-common-profile fault=denied payload=none\n"
            )
            report["guest_log"]["sha256"] = hashlib.sha256(log_path.read_bytes()).hexdigest()
            report_path.write_text(json.dumps(report), encoding="utf-8")
            validate(report_path)

    def test_signed_app_mapping_ready_requires_synthetic_disclosure_and_status_peer(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            report_path = self.make_bundle(root)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            descriptor = (
                Path(__file__).resolve().parents[1]
                / "sdk/c-abi/contracts/status-mapping-descriptor-v1.json"
            ).read_bytes()
            descriptor_path = root / "status-mapping-descriptor-v1.json"
            descriptor_path.write_bytes(descriptor)
            peer = root / "2b-status-peer-qemu.log"
            peer.write_text(
                "status_peer_handshake=passed request_index=1\n"
                "status_peer_request_validated=passed request_index=1\n"
                "status_peer_response_sent=passed request_index=1\n"
            )
            manifest = {
                "manifest_version": 1,
                "app_id": "org.ozmaos.qemu-broker-e2e",
                "required_capabilities": ["org.ozma.status.read", "org.ozma.mapping.bootstrap"],
            }
            manifest_path = root / "app-manifest.json"
            manifest_path.write_text(json.dumps(manifest, separators=(",", ":")))
            envelope = {"manifest_bytes": list(json.dumps(manifest, separators=(",", ":")).encode())}
            envelope_path = root / "app-envelope.json"
            envelope_path.write_text(json.dumps(envelope, separators=(",", ":")))
            catalog = {"apps": [{
                "app_id": manifest["app_id"],
                "manifest": envelope,
                "allowed_operations": ["mapping_bootstrap", "status_read"],
            }]}
            catalog_path = root / "apps-v1.json"
            catalog_path.write_text(json.dumps(catalog, separators=(",", ":")))

            def artifact(path: Path) -> dict[str, str]:
                return {"path": str(path.relative_to(root)), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}

            descriptor_digest = hashlib.sha256(descriptor).hexdigest()
            report["forced_kernel_status"] = {
                "runtime_path": (
                    "signed app operation 31 -> OFFER/SELECT/CONFIRM/READY with a synthetic broker-session responder -> "
                    "shared READY gate -> operation 30 -> DevelopmentKernelQuicStatusSource -> candidate QUIC status peer; "
                    "no carrier negotiation"
                ),
                "peer_log_sha256": artifact(peer)["sha256"],
                "mapping_bootstrap": {
                    "operation": 31,
                    "records": ["OFFER", "SELECT", "CONFIRM", "READY"],
                    "ready_reached": True,
                    "status_read_operation": 30,
                    "status_delivered_after_ready": True,
                    "sdk_descriptor": {"path": descriptor_path.name, "sha256": descriptor_digest},
                    "channel": "synthetic responder over the signed app's actual broker session",
                    "carrier_negotiation": False,
                    "authorization_artifacts": {
                        "signed_app_manifest": artifact(manifest_path),
                        "signed_app_envelope": artifact(envelope_path),
                        "app_catalog": artifact(catalog_path),
                    },
                },
                "limitations": ["synthetic broker responder exchanges control records; no real carrier negotiation was exercised"],
            }
            log = root / report["guest_log"]["path"]
            log.write_text(
                log.read_text(encoding="utf-8")
                + "ozmaos-app-e2e: mapping READY and StatusRead, settings, OzmaFS and FS7 checks passed\n"
                + f"ozmaos-2b-mapping-protocol descriptor_sha256={descriptor_digest} records=OFFER,SELECT,CONFIRM,READY ready=true synthetic_responder=true\n"
                + "ozmaos-2b-mapping-ready synthetic_responder=READY status_read=delivered carrier_negotiation=none\n"
                + "ozmaos-2b-app-status-delivered profile=org.ozma.indicators/1 generation=7 sequence=19\n"
            )
            report["guest_log"]["sha256"] = hashlib.sha256(log.read_bytes()).hexdigest()
            report_path.write_text(json.dumps(report), encoding="utf-8")
            validate(report_path)

            log.write_text(
                log.read_text(encoding="utf-8").replace(
                    "status_read=delivered", "status_read=pending"
                ),
                encoding="utf-8",
            )
            report["guest_log"]["sha256"] = hashlib.sha256(log.read_bytes()).hexdigest()
            report_path.write_text(json.dumps(report), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "mapping READY and subsequent StatusRead guest markers are out of order"):
                validate(report_path)

            log.write_text(
                log.read_text(encoding="utf-8").replace(
                    "status_read=pending", "status_read=delivered"
                ),
                encoding="utf-8",
            )
            report["guest_log"]["sha256"] = hashlib.sha256(log.read_bytes()).hexdigest()
            report_path.write_text(json.dumps(report), encoding="utf-8")

            peer.write_text(
                "status_peer_handshake=passed request_index=1\n"
                "status_peer_request_validated=passed request_index=1\n"
                "status_peer_response_sent=passed request_index=3\n"
            )
            report["forced_kernel_status"]["peer_log_sha256"] = artifact(peer)["sha256"]
            report_path.write_text(json.dumps(report), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "status peer delivery evidence is incomplete"):
                validate(report_path)

            peer.write_text(
                "status_peer_handshake=passed request_index=1\n"
                "status_peer_request_validated=passed request_index=1\n"
                "status_peer_response_sent=passed request_index=1\n"
            )
            report["forced_kernel_status"]["peer_log_sha256"] = artifact(peer)["sha256"]
            report_path.write_text(json.dumps(report), encoding="utf-8")
            validate(report_path)

            report["forced_kernel_status"]["mapping_bootstrap"]["carrier_negotiation"] = True
            report_path.write_text(json.dumps(report), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "mapping READY report"):
                validate(report_path)

            report["forced_kernel_status"]["mapping_bootstrap"]["carrier_negotiation"] = False
            log.write_text(
                "ozmaos-app-e2e: mapping READY and StatusRead, settings, OzmaFS and FS7 checks passed\n"
                + "ozmaos-2b-app-status-delivered profile=org.ozma.indicators/1 generation=7 sequence=19\n"
                + "ozmaos-2b-mapping-protocol descriptor_sha256="
                + descriptor_digest
                + " records=OFFER,SELECT,CONFIRM,READY ready=true synthetic_responder=true\n"
                + "ozmaos-2b-mapping-ready synthetic_responder=READY status_read=delivered carrier_negotiation=none\n"
            )
            report["guest_log"]["sha256"] = hashlib.sha256(log.read_bytes()).hexdigest()
            report_path.write_text(json.dumps(report), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "out of order"):
                validate(report_path)

    def test_unavailable_kernel_link_stub_is_digest_bound_and_not_candidate_transport(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            report_path = self.make_bundle(root)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            log_path = root / report["guest_log"]["path"]
            log_path.write_text(
                log_path.read_text(encoding="utf-8")
                + "ozmaos-2b-app-status-denied case=unavailable-kernel fault=backend_unavailable payload=none\n",
                encoding="utf-8",
            )
            report["guest_log"]["sha256"] = hashlib.sha256(log_path.read_bytes()).hexdigest()
            peer_log = root / "2b-status-peer-qemu.log"
            peer_log.write_text("status_peer_no_connection=passed\n", encoding="utf-8")
            source = root / "unavailable-kernel-helper-stub.c"
            source.write_text("/* link-only test stub */\n", encoding="utf-8")
            library = root / "unavailable-kernel-helper-stub.so.1.0.0"
            library.write_bytes(b"link-only stub fixture")

            def artifact(path: Path) -> dict[str, str]:
                return {
                    "path": str(path.relative_to(root)),
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                }

            report["forced_kernel_status"] = {
                "runtime_path": (
                    "app Unix broker request -> catalog/session authorization -> "
                    "ForcedKernelStatusBrokerService -> UnavailableKernelQuicStatusSource"
                ),
                "peer_log_sha256": artifact(peer_log)["sha256"],
                "negative_case": {
                    "case": "unavailable-kernel",
                    "expected_typed_fault": "backend_unavailable",
                    "failure_stage": "authenticated_source_unavailable",
                    "payload_delivered": False,
                    "fallback_provider_accessed": False,
                    "network_ping_readiness": "passed",
                    "peer_expectation": "no_connection",
                },
                "limitations": [
                    "a link-only QUIC ABI test stub satisfied dynamic loading and was not called; candidate transport was not used",
                ],
                "helper_test_stub": {
                    "kind": "link-only-unavailable-source-test-stub",
                    "candidate_transport_used": False,
                    "source": artifact(source),
                    "library": artifact(library),
                    "called": False,
                },
            }
            report_path.write_text(json.dumps(report), encoding="utf-8")
            validate(report_path)

            report["forced_kernel_status"]["helper_test_stub"]["candidate_transport_used"] = True
            report_path.write_text(json.dumps(report), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "cannot claim candidate transport"):
                validate(report_path)

    def test_ordinary_positive_status_session_requires_three_peer_responses(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            report_path = self.make_bundle(root)
            peer = root / "2b-status-peer-qemu.log"
            peer.write_text(
                "status_peer_handshake=passed request_index=1\n"
                "status_peer_request_validated=passed request_index=1\n"
                "status_peer_response_sent=passed request_index=3\n",
                encoding="utf-8",
            )
            report = json.loads(report_path.read_text(encoding="utf-8"))
            report["forced_kernel_status"] = {
                "peer_log_sha256": hashlib.sha256(peer.read_bytes()).hexdigest(),
                "status_sample": {"profile": "org.ozma.indicators/1", "generation": 7, "sequence": 19},
            }
            report_path.write_text(json.dumps(report), encoding="utf-8")
            validate(report_path)

            peer.write_text(
                "status_peer_handshake=passed request_index=1\n"
                "status_peer_request_validated=passed request_index=1\n"
                "status_peer_response_sent=passed request_index=1\n",
                encoding="utf-8",
            )
            report["forced_kernel_status"]["peer_log_sha256"] = hashlib.sha256(peer.read_bytes()).hexdigest()
            report_path.write_text(json.dumps(report), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "three authorized requests"):
                validate(report_path)

    def test_parent_directory_symlink_cannot_escape_bundle(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "bundle"
            root.mkdir()
            report = self.make_bundle(root)
            outside = Path(temp) / "outside"
            outside.mkdir()
            (outside / "sdk_header.h").write_bytes(b"external")
            (root / "cabi-settings/inputs").rename(root / "cabi-settings/inputs-original")
            (root / "cabi-settings/inputs").symlink_to(outside, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "symlink in bundle path"):
                validate(report)


if __name__ == "__main__":
    unittest.main()
