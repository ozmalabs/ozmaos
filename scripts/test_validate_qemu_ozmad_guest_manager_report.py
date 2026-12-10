import json
import tempfile
import unittest
from pathlib import Path

from scripts.qemu_ozmad_guest_manager_report import validate


class QemuOzmadManagerReportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "inputs").mkdir()
        (self.root / "metadata").mkdir()
        (self.root / "state/hypervisor-dev").mkdir(parents=True)
        self.report_path = self.root / "qemu-ozmad-guest-manager-report.json"
        self._write_bundle()

    def tearDown(self):
        self.temp.cleanup()

    def _write(self, relative, data):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return {"path": relative, "sha256": __import__("hashlib").sha256(data).hexdigest()}

    def _write_bundle(self):
        inputs = {
            name: self._write(f"inputs/{name}.bin", name.encode())
            for name in ("provisional-kernel", "initramfs", "qemu", "manager", "smoke", "runner", "report-validator")
        }
        profile = self._write("metadata/profile.json", b"{}")
        capabilities_doc = {
            "qualification": "none",
            "capabilities": [
                {"id": "ozmad-qemu-child-lifecycle-development", "status": "supported_with_limits", "enforcement": "observed_only"},
                {"id": "ozmad-vm-workload-backend", "status": "unsupported", "enforcement": "unsupported"},
            ],
        }
        capabilities = self._write("metadata/capabilities.json", json.dumps(capabilities_doc).encode())
        matrix = self._write("metadata/matrix.json", json.dumps({"families": [{"id": "family-core-hypervisor"}]}).encode())
        logs = self._write("guest-manager.log", b"passed")
        serial = self._write("state/hypervisor-dev/serial.log", b"hypervisor_guest_boot=passed")
        journal = self._write("state/hypervisor-dev/guest.json", b"{}")
        artifacts = {"profile": profile, "capabilities": capabilities, "family_matrix": matrix,
                     "guest_manager_log": logs, "serial_log": serial, "journal": journal}
        report = {
            "report_version": 1, "family_id": "family-core-hypervisor", "classification": "development-only",
            "qualification": "none", "result": "passed",
            "events": ["booted", "paused", "fresh-manager-adopted", "resumed", "stopped"],
            "qemu": {"cpu_model": "max"},
            "manager": {"process_identity_bound": True, "qmp_control": True, "checksummed_journal": True,
                        "single_writer_lock": True, "manager_process_restart_adoption": True,
                        "supervisor_backend_integrated": False},
            "inputs": {"provisional_kernel": inputs["provisional-kernel"], "initramfs": inputs["initramfs"],
                       "qemu": inputs["qemu"], "manager_source": inputs["manager"],
                       "smoke_source": inputs["smoke"], "runner": inputs["runner"],
                       "report_validator": inputs["report-validator"]},
            "artifacts": artifacts,
        }
        self.report_path.write_text(json.dumps(report), encoding="utf-8")

    def test_closed_report_survives_relocation(self):
        relocated = Path(self.temp.name).parent / f"{Path(self.temp.name).name}-relocated"
        import shutil
        shutil.copytree(self.root, relocated)
        try:
            self.assertEqual(validate(relocated)["result"], "passed")
        finally:
            shutil.rmtree(relocated)

    def test_artifact_mutation_is_rejected(self):
        (self.root / "state/hypervisor-dev/serial.log").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "changed artifact"):
            validate(self.root)

    def test_supervisor_capability_promotion_is_rejected(self):
        report = json.loads(self.report_path.read_text())
        cap_path = self.root / report["artifacts"]["capabilities"]["path"]
        caps = json.loads(cap_path.read_text())
        caps["capabilities"][1]["status"] = "supported"
        cap_path.write_text(json.dumps(caps))
        report["artifacts"]["capabilities"]["sha256"] = __import__("hashlib").sha256(cap_path.read_bytes()).hexdigest()
        self.report_path.write_text(json.dumps(report))
        with self.assertRaisesRegex(ValueError, "must remain unsupported"):
            validate(self.root)

    def test_parent_directory_symlink_cannot_escape_bundle(self):
        import shutil
        outside = Path(self.temp.name).parent / f"{Path(self.temp.name).name}-outside"
        outside.mkdir()
        try:
            (outside / "provisional-kernel.bin").write_bytes(b"provisional-kernel")
            shutil.rmtree(self.root / "inputs")
            (self.root / "inputs").symlink_to(outside, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "symlink in bundle path"):
                validate(self.root)
        finally:
            shutil.rmtree(outside)


if __name__ == "__main__":
    unittest.main()
