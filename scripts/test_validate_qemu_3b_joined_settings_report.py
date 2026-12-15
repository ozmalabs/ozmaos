#!/usr/bin/env python3
import hashlib
import json
import pathlib
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parent.parent
VALIDATOR = ROOT / "scripts/validate-qemu-3b-joined-settings-report.py"
POLICY = b'{"format":1,"settings_instance_continuity":true}\n'
POLICY_DISABLED = b'{"format":1,"settings_instance_continuity":false}\n'
MARKERS = {
    "seed.qemu.log": "3b-app-result=seeded-r1",
    "trial1.qemu.log": "3b-app-result=trial-request-sent-reply-not-read",
    "trial1.qemu.log#oneshot": "bootcount-oneshot-consumed=yes",
    "rollback.qemu.log": "3b-app-result=fallback-replay-read-generation-ok",
    "recovery.qemu.log": "3b-app-result=recovery-value-ok",
    "different-instance.qemu.log": "3b-app-result=different-instance-replay-outcome-uncertain",
    "continuity-disabled.qemu.log": "3b-app-result=continuity-disabled-replay-outcome-uncertain",
}
UPDATE_MARKERS = {
    "seed.qemu.log": "update-selector-trial=selected journal-revision=2 entry=ozma-b+1-0.efi",
    "seed.qemu.log#oneshot": "update-selector-oneshot=selected entry=ozma-b*.efi",
    "rollback.qemu.log": "ozmad-update-transaction-fallback=applied-and-reopened active=active-A",
    "rollback.qemu.log#fallback": "3b-counted-trial-fallback-detected=yes",
}
CORRELATION = {
    "log_artifact": "rollback.qemu.log",
    "log_marker": "3b-fallback-boot-claim=",
    "active_generation": "active-A",
    "activation_transition": "activation-A-B-test",
    "rollback_transition": "rollback-B-A-test",
    "rollback_receipt": "qemu-3b-fallback-A-after-B",
    "qualification": "test-signed-model-only",
}


def sample_claim():
    evidence = {"mesh": "test-evidence", "id": "fallback-A-measurement"}
    digest_a, digest_b = "a" * 64, "b" * 64
    return {
        "claim": {"status": "appraised", "mode": "protected"},
        "appraisal": {"evidence": [evidence]},
        "generations": [
            {"id": "active-A", "role": "active", "digest": f"sha256:{digest_a}", "bootEvidence": [evidence]},
            {"id": "trial-B", "role": "standby", "digest": f"sha256:{digest_b}"},
        ],
        "transitions": [
            {"id": "activation-A-B-test", "kind": "activation", "from": {"generation": "active-A"}, "to": {"generation": "trial-B"}},
            {"id": "rollback-B-A-test", "kind": "rollback", "from": {"generation": "trial-B"}, "to": {"generation": "active-A"}, "rollbackReason": "synthetic trial health rejection", "receipts": [{"id": "qemu-3b-fallback-A-after-B"}]},
        ],
        "limitations": ["no independent appraisal or production authority"],
    }


def cpio_entry(name: str, mode: int, content: bytes = b"") -> bytes:
    fields = [1, mode, 0, 0, 1, 0, len(content), 0, 0, 0, 0, len(name) + 1, 0]
    header = b"070701" + b"".join(f"{value:08x}".encode() for value in fields)
    result = header + name.encode() + b"\0"
    result += b"\0" * ((-len(result)) % 4)
    result += content
    result += b"\0" * ((-len(content)) % 4)
    return result


class JoinedSettingsReportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ozma-3b-report-test-")
        self.base = pathlib.Path(self.temp.name)
        self.policy_path = self.base / "settings-continuity-policy.json"
        self.policy_path.write_bytes(POLICY)
        self.trust_policy_path = self.base / "core-generation-trust.json"
        self.trust_policy_path.write_text(json.dumps({
            "format": 1,
            "algorithm": "ml-dsa-65-v1",
            "key_id": "core-test-key",
            "public_key_hex": "ab" * 32,
        }) + "\n")
        self.runner = self.base / "runner.sh"
        self.runner.write_text("test runner input\n")
        self.status_profile_path = self.base / "status-profile.json"
        self.status_profile_path.write_text(json.dumps({"max_age_ms": 300000}) + "\n")
        initrd = b"".join(
            [
                cpio_entry("etc", 0o040755),
                cpio_entry("etc/ozma", 0o040755),
                cpio_entry("etc/ozma/settings-continuity-policy.json", 0o100600, POLICY),
                cpio_entry("etc/ozma/core-generation-trust.json", 0o100600, self.trust_policy_path.read_bytes()),
                cpio_entry("TRAILER!!!", 0),
            ]
        )
        self.report = {
            "report_version": 2,
            "result": "passed",
            "source": {"runner": self.record(self.runner)},
            "inputs": {
                "settings_continuity_core_policy": {**self.record(self.policy_path), "guest_owner_uid": 0, "guest_mode": "0600"},
                "core_generation_trust_policy": {**self.record(self.trust_policy_path), "guest_owner_uid": 0, "guest_mode": "0600"},
                "status_profile": self.record(self.status_profile_path),
                "status_provider": {
                    "classification": "simulated-development",
                    "transport": "none",
                    "qualification": "none",
                    "runtime_observation": {
                        "log_artifact": "rollback.qemu.log",
                        "marker": "ozmad-broker: status_provider_classification=",
                        "value": "simulated-development",
                    },
                },
            },
            "artifacts": {},
            "phase_results": [{"result": "passed"} for _ in range(6)],
            "fallback_boot_claim": CORRELATION,
        }
        self.outcome = {
            "report_version": 1,
            "classification": "development-only",
            "qualification": "none",
            "journal_revision": 3,
            "active_generation": "active-A",
            "active_artifact_sha256": "a" * 64,
            "trial_outcome": {
                "version": 2,
                "signature_algorithm": "ml-dsa-65-v1",
                "signer_key_id": "core-trial-outcome-test",
                "generation_id": "trial-B",
                "artifact_sha256": "b" * 64,
                "decision": "health_rejected",
                "boot_attempt_id": CORRELATION["rollback_receipt"],
            },
        }
        outcome_line = json.dumps(self.outcome, separators=(",", ":"))
        self.report["update_transaction_outcome"] = {
            "log_artifact": "rollback.qemu.log",
            "log_marker": "3b-update-outcome=",
            "report_sha256": hashlib.sha256(outcome_line.encode()).hexdigest(),
            "active_generation": "active-A",
            "active_artifact_sha256": "a" * 64,
            "trial_generation": "trial-B",
            "trial_artifact_sha256": "b" * 64,
            "decision": "health_rejected",
            "boot_attempt_id": CORRELATION["rollback_receipt"],
            "journal_revision": 3,
            "classification": "development-only",
            "qualification": "none",
        }
        self.disabled_policy_path = self.base / "settings-continuity-policy-disabled.json"
        self.disabled_policy_path.write_bytes(POLICY_DISABLED)
        self.report["inputs"]["settings_continuity_disabled_policy"] = {
            **self.record(self.disabled_policy_path), "guest_owner_uid": 0, "guest_mode": "0600"
        }
        for name, embedded_policy in (
            ("A-active.initrd", POLICY),
            ("B-trial-write.initrd", POLICY),
            ("recovery-verify.initrd", POLICY),
            ("different-different-instance.initrd", POLICY),
            ("disabled-continuity-disabled.initrd", POLICY_DISABLED),
        ):
            path = self.base / name
            path.write_bytes(b"".join([
                cpio_entry("etc", 0o040755),
                cpio_entry("etc/ozma", 0o040755),
                cpio_entry("etc/ozma/settings-continuity-policy.json", 0o100600, embedded_policy),
                cpio_entry("etc/ozma/core-generation-trust.json", 0o100600, self.trust_policy_path.read_bytes()),
                cpio_entry("TRAILER!!!", 0),
            ]))
            self.report["artifacts"][name] = self.record(path)
        for name, instance in (
            ("apps-A.json", "org.ozmaos.qemu.3b-joined-settings.instance"),
            ("apps-B.json", "org.ozmaos.qemu.3b-joined-settings.instance"),
            ("apps-recovery.json", "org.ozmaos.qemu.3b-joined-settings.instance"),
            ("apps-different.json", "org.ozmaos.qemu.3b-joined-settings.instance-different"),
            ("apps-disabled.json", "org.ozmaos.qemu.3b-joined-settings.instance"),
        ):
            path = self.base / name
            path.write_text(json.dumps({"apps": [{
                "app_id": "org.ozmaos.qemu.3b-joined-settings",
                "app_instance": instance,
                "settings": {"instance_continuity_authorized": True},
            }]}))
            self.report["artifacts"][name] = self.record(path)
        log_markers = {}
        for marker_map in (MARKERS, UPDATE_MARKERS):
            for key, marker in marker_map.items():
                name = key.split("#", 1)[0]
                log_markers.setdefault(name, []).append(marker)
        for name, markers in log_markers.items():
            path = self.base / name
            content = "\n".join(dict.fromkeys(markers)) + "\n3b-status-profile-refreshed-ms=123456789\n"
            if name == "rollback.qemu.log":
                content += "ozmad-broker: status_provider_classification=simulated-development\n"
                content += "3b-update-outcome=" + outcome_line + "\n"
                content += CORRELATION["log_marker"] + json.dumps(sample_claim(), separators=(",", ":")) + "\n"
            path.write_text(content)
            self.report["artifacts"][name] = self.record(path)
        self.report["artifacts"]["settings-continuity-policy.json"] = self.record(self.policy_path)
        self.report_path = self.base / "report.json"
        self.save_report()

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def record(path: pathlib.Path) -> dict:
        data = path.read_bytes()
        return {"path": path.name, "size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}

    def save_report(self):
        self.report_path.write_text(json.dumps(self.report))

    def validate(self):
        return subprocess.run(["python3", str(VALIDATOR), str(self.report_path)], text=True, capture_output=True)

    def test_accepts_valid_dual_opt_in_evidence(self):
        result = self.validate()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_accepts_legacy_version_one_without_generation_policy(self):
        self.report["report_version"] = 1
        del self.report["inputs"]["core_generation_trust_policy"]
        self.save_report()
        result = self.validate()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_rejects_missing_version_two_generation_policy(self):
        del self.report["inputs"]["core_generation_trust_policy"]
        self.save_report()
        self.assertNotEqual(self.validate().returncode, 0)

    def test_rejects_wrong_generation_policy_guest_metadata(self):
        self.report["inputs"]["core_generation_trust_policy"]["guest_mode"] = "0644"
        self.save_report()
        self.assertNotEqual(self.validate().returncode, 0)

    def test_rejects_malformed_generation_policy(self):
        self.trust_policy_path.write_text('{"format":1,"algorithm":"unknown"}\n')
        self.report["inputs"]["core_generation_trust_policy"] = {
            **self.record(self.trust_policy_path), "guest_owner_uid": 0, "guest_mode": "0600"
        }
        self.save_report()
        self.assertNotEqual(self.validate().returncode, 0)

    def test_rejects_missing_core_policy_reference(self):
        del self.report["inputs"]["settings_continuity_core_policy"]
        self.save_report()
        self.assertNotEqual(self.validate().returncode, 0)

    def test_rejects_tampered_core_policy(self):
        self.policy_path.write_text('{"format":1,"settings_instance_continuity":false}\n')
        self.assertNotEqual(self.validate().returncode, 0)

    def test_rejects_missing_phase_marker(self):
        log = self.base / "recovery.qemu.log"
        log.write_text("guest timed out\n")
        self.report["artifacts"][log.name] = self.record(log)
        self.save_report()
        self.assertNotEqual(self.validate().returncode, 0)

    def test_rejects_missing_different_instance_uncertainty_evidence(self):
        log = self.base / "different-instance.qemu.log"
        log.write_text("3b-app-result=passed-without-check\n")
        self.report["artifacts"][log.name] = self.record(log)
        self.save_report()
        self.assertNotEqual(self.validate().returncode, 0)

    def test_rejects_wrong_instance_binding(self):
        catalog = self.base / "apps-different.json"
        catalog.write_text(json.dumps({"apps": [{
            "app_id": "org.ozmaos.qemu.3b-joined-settings",
            "app_instance": "org.ozmaos.qemu.3b-joined-settings.instance",
            "settings": {"instance_continuity_authorized": True},
        }]}))
        self.report["artifacts"][catalog.name] = self.record(catalog)
        self.save_report()
        self.assertNotEqual(self.validate().returncode, 0)

    def test_rejects_missing_update_transaction_lifecycle_marker(self):
        log = self.base / "seed.qemu.log"
        log.write_text(MARKERS[log.name] + "\n3b-status-profile-refreshed-ms=123456789\n")
        self.report["artifacts"][log.name] = self.record(log)
        self.save_report()
        result = self.validate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("UpdateTransaction lifecycle marker", result.stderr)

    def test_rejects_claim_not_bound_to_active_a(self):
        log = self.base / "rollback.qemu.log"
        log.write_text(MARKERS[log.name] + "\n3b-status-profile-refreshed-ms=123456789\n" + CORRELATION["log_marker"] + json.dumps({**sample_claim(), "generations": [{"id": "B", "role": "active"}]}) + "\n")
        self.report["artifacts"][log.name] = self.record(log)
        self.save_report()
        self.assertNotEqual(self.validate().returncode, 0)


if __name__ == "__main__":
    unittest.main()
