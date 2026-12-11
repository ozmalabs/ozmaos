#!/usr/bin/env python3
import hashlib
import json
import pathlib
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parent.parent
VALIDATOR = ROOT / "scripts/validate-qemu-0d-0e-2b-guest-report.py"
SOURCES = (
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


class GuestReportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ozma-0d-0e-2b-report-")
        self.base = pathlib.Path(self.temp.name)
        (self.base / "inputs/sources").mkdir(parents=True)
        self.report = {"report_version": 1, "classification": "development-qemu-0d-0e-2b-guest-probe", "evidence_level": "guest-tested", "qualification": "none", "result": "passed"}
        runner = self.write("inputs/runner.sh", b"runner\n")
        writer = self.write("inputs/write-report.py", b"report writer\n")
        validator = self.write("inputs/validate-report.py", b"report validator\n")
        helper_source = self.write("inputs/helper.rs", b"helper source\n")
        self.report["source"] = {
            "runner": self.record(runner),
            "report_writer": self.record(writer),
            "report_validator": self.record(validator),
            "helper_source": self.record(helper_source),
            "implementation_sources": {},
        }
        for name in SOURCES:
            path = self.write("inputs/sources/" + name, name.encode())
            self.report["source"]["implementation_sources"][name] = self.record(path)
        kernel = self.write("inputs/provisional-vmlinuz", b"test kernel")
        qemu = self.write("inputs/qemu-system-x86_64", b"test qemu")
        self.report["environment"] = {"kernel": self.record(kernel), "qemu": self.record(qemu)}
        helper = self.write("inputs/helper", b"static helper")
        initrd = self.write("guest.initrd", b"initrd")
        log = self.write("guest.qemu.log", ("\n".join(MARKERS) + "\n").encode())
        self.report["artifacts"] = {"inputs/helper": self.record(helper), "guest.initrd": self.record(initrd), "guest.qemu.log": self.record(log)}
        self.report["phase_results"] = [{"result": "passed"}, {"result": "passed"}, {"result": "passed", "scope": "serve_one wire request; BrokerServices StatusRead dispatch; RuntimeContext forced-handler adapter"}]
        self.report["limitations"] = ["Synthetic inputs; no authenticated listener or authenticated carrier, independent appraisal; this does not pass or qualify 2B."]
        self.report_path = self.base / "report.json"
        self.save()

    def tearDown(self):
        self.temp.cleanup()

    def write(self, relpath, data):
        path = self.base / relpath
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def record(self, path):
        data = path.read_bytes()
        return {"path": path.relative_to(self.base).as_posix(), "size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}

    def save(self):
        self.report_path.write_text(json.dumps(self.report))

    def validate(self):
        return subprocess.run(["python3", str(VALIDATOR), str(self.report_path)], capture_output=True, text=True)

    def test_accepts_closed_development_report(self):
        result = self.validate()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_rejects_missing_implementation_source(self):
        del self.report["source"]["implementation_sources"][SOURCES[0]]
        self.save()
        self.assertNotEqual(self.validate().returncode, 0)

    def test_rejects_tampered_helper_source(self):
        (self.base / self.report["source"]["helper_source"]["path"]).write_bytes(b"tampered")
        self.assertNotEqual(self.validate().returncode, 0)

    def test_rejects_missing_guest_marker(self):
        log = self.base / "guest.qemu.log"
        log.write_text("guest-result=failed\n")
        self.report["artifacts"]["guest.qemu.log"] = self.record(log)
        self.save()
        self.assertNotEqual(self.validate().returncode, 0)


if __name__ == "__main__":
    unittest.main()
