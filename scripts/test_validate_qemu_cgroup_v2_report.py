import copy
import hashlib
import importlib.util
import json
import pathlib
import tempfile
import unittest

_SPEC = importlib.util.spec_from_file_location(
    "qemu_cgroup_v2_report_validator",
    pathlib.Path(__file__).with_name("validate-qemu-cgroup-v2-report.py"),
)
_VALIDATOR = importlib.util.module_from_spec(_SPEC)
assert _SPEC.loader is not None
_SPEC.loader.exec_module(_VALIDATOR)
MARKERS = _VALIDATOR.MARKERS
BASE_MARKERS = _VALIDATOR.BASE_MARKERS
validate = _VALIDATOR.validate


class QemuCgroupV2ReportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ozmaos-cgroup-report-")
        self.root = pathlib.Path(self.temp.name)
        self.report_path = self.root / "boot-report.json"
        self.log = self.root / "qemu.log"
        self.fixture_digest = "a" * 64
        self.log.write_text(
            "p2-cgroup-fixture-sha256=" + self.fixture_digest + "\n"
            + "\n".join(MARKERS) + "\n",
            encoding="utf-8",
        )
        self.value = {
            "report_version": 1,
            "classification": "development-only",
            "qualification": "none",
            "result": "passed",
            "kernel_sha256": "b" * 64,
            "probe_sha256": "c" * 64,
            "initramfs_sha256": "d" * 64,
            "runner_sha256": "e" * 64,
            "qemu": {"path": "/usr/bin/qemu-system-x86_64", "sha256": "f" * 64, "version": "QEMU test"},
            "observation_timeout_seconds": 30,
            "guest_log": {
                "path": self.log.name,
                "size_bytes": self.log.stat().st_size,
                "sha256": hashlib.sha256(self.log.read_bytes()).hexdigest(),
            },
            "guest_markers": MARKERS.copy(),
            "capability_p2": {
                "fixture_sha256": self.fixture_digest,
                "process_tree_containment": "hard",
                "prepare_spawned": False,
                "o1_capabilities": {
                    "trusted_artifact_verification": "hard",
                    "process_tree_containment": "hard",
                },
                "start_live_owners": 1,
                "start_effects": 1,
                "cgroup_populated_during_run": True,
                "worker_readiness_authenticated": True,
                "interrupted_readiness_replayed": True,
                "worker_readiness_ack_retry": "first_reply_dropped_exact_retry_replayed",
                "readmit_after_restart": "unsupported",
                "replacement_after_readmit_attempt": False,
                "fences": 1,
                "late_readiness_denied": True,
                "active_sessions_after_revoke": 0,
                "cgroup_populated_after_cleanup": False,
                "cgroup_removed_after_cleanup": True,
                "o1_transport": {
                    "transport": "forwarded Unix socket + bounded owner queue + serialized runtime owner loop",
                    "authorization": "synthetic peer policy + exact persisted dispatch + ozc1 verifier; A4 grant not wired",
                    "operations": ["capabilities", "prepare", "start", "observe", "reconcile", "revoke", "stop", "cancel"],
                    "qualification": "none",
                },
                "o1_receipts": {
                    "scope": "authorized controller/peer/dispatch/provider scope; bearer token excluded",
                    "pending_before_handler": True,
                    "unauthorized_request_persisted": False,
                    "reopened_pending": "unresolved",
                    "changed_typed_request": "conflict",
                    "start_reply_dropped": True,
                    "journal_reopened_before_exact_retry": True,
                    "outer_response": "exact_serialized_replay",
                    "outer_request_receipt_replays": 1,
                    "inner_workload_start_effects": 1,
                    "max_live_owners": 1,
                    "automatic_pending_reexecution": False,
                    "production_endpoint": False,
                    "qualification": "none",
                },
                "qualification": "none",
            },
        }

    def tearDown(self):
        self.temp.cleanup()

    def test_valid_closed_report_binds_log_and_lifecycle_fixture(self):
        validate(self.value, self.report_path)

    def test_valid_baseline_report_without_p2_fields(self):
        self.log.write_text("\n".join(BASE_MARKERS) + "\n", encoding="utf-8")
        value = copy.deepcopy(self.value)
        del value["capability_p2"]
        value["guest_markers"] = BASE_MARKERS.copy()
        value["guest_log"]["size_bytes"] = self.log.stat().st_size
        value["guest_log"]["sha256"] = hashlib.sha256(self.log.read_bytes()).hexdigest()
        validate(value, self.report_path)

    def test_rejects_process_tree_capability_downgrade(self):
        value = copy.deepcopy(self.value)
        value["capability_p2"]["process_tree_containment"] = "best_effort"
        with self.assertRaisesRegex(ValueError, "lifecycle/containment"):
            validate(value, self.report_path)

    def test_rejects_claimed_readmit_or_replacement(self):
        value = copy.deepcopy(self.value)
        value["capability_p2"]["readmit_after_restart"] = "passed"
        with self.assertRaisesRegex(ValueError, "lifecycle/containment"):
            validate(value, self.report_path)

    def test_rejects_missing_late_readiness_denial_marker(self):
        value = copy.deepcopy(self.value)
        value["guest_markers"].remove("p2-cgroup-revoke-stop=one-fence,late-readiness-denied,active-sessions=0")
        with self.assertRaisesRegex(ValueError, "marker set"):
            validate(value, self.report_path)

    def test_rejects_guest_log_tampering(self):
        self.log.write_text("changed\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "size mismatch|digest mismatch"):
            validate(self.value, self.report_path)

    def test_rejects_missing_o1_transport_marker(self):
        value = copy.deepcopy(self.value)
        value["guest_markers"].remove(
            "p2-cgroup-o1-transport=forwarded-unix-socket,bounded-owner-queue,serialized-runtime-owner,peer-policy,persisted-dispatch,ozc1-grant,allowlist=capabilities,prepare,start,observe,reconcile,revoke,stop,cancel"
        )
        with self.assertRaisesRegex(ValueError, "marker set"):
            validate(value, self.report_path)

    def test_rejects_missing_o1_reconcile_marker(self):
        value = copy.deepcopy(self.value)
        value["guest_markers"].remove(
            "p2-cgroup-o1-reconcile=recovery-required,readmission-unsupported,replacement-starts=0"
        )
        with self.assertRaisesRegex(ValueError, "marker set"):
            validate(value, self.report_path)

    def test_rejects_missing_o1_prepare_marker(self):
        value = copy.deepcopy(self.value)
        value["guest_markers"].remove(
            "p2-cgroup-o1-prepare=trusted-intent,committed,spawned=0"
        )
        with self.assertRaisesRegex(ValueError, "marker set"):
            validate(value, self.report_path)

    def test_rejects_missing_o1_capability_report(self):
        value = copy.deepcopy(self.value)
        value["capability_p2"]["o1_capabilities"]["process_tree_containment"] = "unsupported"
        with self.assertRaisesRegex(ValueError, "lifecycle/containment"):
            validate(value, self.report_path)

    def test_rejects_o1_transport_scope_downgrade(self):
        value = copy.deepcopy(self.value)
        value["capability_p2"]["o1_transport"]["transport"] = "direct handler call"
        with self.assertRaisesRegex(ValueError, "lifecycle/containment"):
            validate(value, self.report_path)

    def test_rejects_o1_receipt_replay_without_one_inner_effect(self):
        value = copy.deepcopy(self.value)
        value["capability_p2"]["o1_receipts"]["inner_workload_start_effects"] = 2
        with self.assertRaisesRegex(ValueError, "lifecycle/containment"):
            validate(value, self.report_path)

    def test_rejects_o1_receipt_claim_without_marker(self):
        value = copy.deepcopy(self.value)
        value["guest_markers"].remove(
            "p2-cgroup-o1-receipts=auth-before-receipt,pending-durable,reopen-unresolved,changed-typed-request-conflict,reply-dropped,reopened-exact-response-replay,outer-receipt-replays=1,inner-workload-start-effects=1,owners=1"
        )
        with self.assertRaisesRegex(ValueError, "marker set"):
            validate(value, self.report_path)


if __name__ == "__main__":
    unittest.main()
