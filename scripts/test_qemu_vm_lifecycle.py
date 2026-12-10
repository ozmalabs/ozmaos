"""Report and journal integrity tests for the generic QEMU VM lifecycle probe."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import tempfile
import unittest

from scripts.qemu_vm_lifecycle import (
    ARTIFACTS,
    CLASSIFICATION,
    EVENTS,
    LIMITATIONS,
    LifecycleJournal,
    QUALIFICATION,
    REPORT_VERSION,
    record_artifacts,
    validate_report,
)


class QemuVmLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        for relative in ARTIFACTS.values():
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"fixture\n")
        (self.root / ARTIFACTS["profile"]).write_text(json.dumps({
            "family_id": "family-core-hypervisor",
            "profile_id": "core-hypervisor-dev-probe-x86_64",
            "classification": "development-only",
            "qualification": "none",
            "scope": "generic-qemu-probe-and-ozmad-child-lifecycle-development-smoke",
        }), encoding="utf-8")
        (self.root / ARTIFACTS["capability_manifest"]).write_text(json.dumps({
            "family_id": "family-core-hypervisor",
            "profile_id": "core-hypervisor-dev-probe-x86_64",
            "classification": "development-only",
            "qualification": "none",
            "capabilities": [
                {"id": "ozmad-vm-workload-backend", "status": "unsupported"},
                {"id": "external-qemu-guest-lifecycle-probe", "status": "supported_with_limits"},
            ],
        }), encoding="utf-8")
        serial = self.root / ARTIFACTS["serial_log"]
        serial.write_text("hypervisor_guest_boot=passed\n", encoding="utf-8")
        matrix = self.root / ARTIFACTS["family_matrix"]
        matrix.write_text(json.dumps({"families": [{
            "id": "family-core-hypervisor",
            "profile": "core-hypervisor-dev-probe-x86_64 (external QEMU lifecycle probe)",
            "inputs": ["external QEMU process lifecycle probe", "hypervisor backend remains unimplemented"],
            "required_evidence": ["guest-lifecycle-conformance", "profile-hardware-conformance"],
        }]}), encoding="utf-8")
        LifecycleJournal(self.root / ARTIFACTS["journal"]).write({"state": "stopped", "events": EVENTS})
        self.report = {
            "report_version": REPORT_VERSION,
            "family_id": "family-core-hypervisor",
            "profile_id": "core-hypervisor-dev-probe-x86_64",
            "classification": CLASSIFICATION,
            "qualification": QUALIFICATION,
            "result": "passed",
            "scope": "generic-qemu-process-lifecycle",
            "acceleration": "kvm",
            "cpu_model": "max",
            "qemu_version": "QEMU emulator version test",
            "kernel_release": "provisional-input",
            "events": list(EVENTS),
            "qmp_observations": ["running", "paused", "running"],
            "guest_markers": ["hypervisor_guest_boot=passed"],
            "limitations": list(LIMITATIONS),
            "artifacts": record_artifacts(self.root),
        }

    def tearDown(self):
        self.temp.cleanup()

    def test_closed_report_validates_and_survives_relocation(self):
        validate_report(self.report, self.root)
        relocated = self.root.parent / f"{self.root.name}-relocated"
        shutil.copytree(self.root, relocated)
        try:
            validate_report(self.report, relocated)
        finally:
            shutil.rmtree(relocated)

    def test_artifact_mutation_is_rejected(self):
        (self.root / ARTIFACTS["serial_log"]).write_text("mutated\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "serial_log artifact"):
            validate_report(self.report, self.root)

    def test_report_cannot_promote_generic_qemu_to_core_hypervisor(self):
        self.report["scope"] = "core-hypervisor-qualified"
        with self.assertRaisesRegex(ValueError, "scope or acceleration"):
            validate_report(self.report, self.root, verify_files=False)

    def test_wrong_qmp_order_is_rejected(self):
        self.report["qmp_observations"] = ["running", "running", "paused"]
        with self.assertRaisesRegex(ValueError, "QMP observations"):
            validate_report(self.report, self.root, verify_files=False)

    def test_family_matrix_must_retain_hypervisor_evidence_gates(self):
        matrix = self.root / ARTIFACTS["family_matrix"]
        matrix.write_text(json.dumps({"families": [{
            "id": "family-core-hypervisor",
            "profile": "core-hypervisor-dev-probe-x86_64",
            "inputs": ["external QEMU process lifecycle probe", "hypervisor backend remains unimplemented"],
            "required_evidence": ["guest-lifecycle-conformance"],
        }]}), encoding="utf-8")
        self.report["artifacts"] = record_artifacts(self.root)
        with self.assertRaisesRegex(ValueError, "dropped required guest lifecycle or hardware evidence"):
            validate_report(self.report, self.root)

    def test_journal_reopen_detects_checksum_tampering(self):
        journal = self.root / ARTIFACTS["journal"]
        envelope = json.loads(journal.read_text(encoding="utf-8"))
        envelope["state"]["state"] = "running"
        journal.write_text(json.dumps(envelope), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "checksum"):
            LifecycleJournal(journal).reopen()


if __name__ == "__main__":
    unittest.main()
