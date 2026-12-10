import tempfile
import unittest
from pathlib import Path

from scripts.kernel_module_probe_report import (
    ARTIFACT_PATHS,
    GUEST_MARKERS,
    LIMITATIONS,
    validate_report,
)


class KernelModuleProbeReportTests(unittest.TestCase):
    def _fixture(self, root: Path):
        output = root / "evidence"
        for path in ARTIFACT_PATHS.values():
            target = output / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(f"fixture {path}")
        (output / ARTIFACT_PATHS["qemu_invocation"]).write_text(
            "machine=q35,accel=tcg\ncpu_model=max\nmemory_mib=768\ncpus=2\n"
        )
        import json
        digest = __import__("hashlib").sha256(b"fixture symvers").hexdigest()
        provenance = {
            "matching_headers_release": "6.8.0-155-generic",
            "mismatched_headers_release": "6.8.0-31-generic",
            "matching_module_symvers_sha256": digest,
            "mismatched_module_symvers_sha256": digest,
            "matching_module_layout_crc": "0x59659c48",
            "mismatched_module_layout_crc": "0x6d75d3d7",
            "matching_module_sha256": __import__("hashlib").sha256((output / ARTIFACT_PATHS["matching_module"]).read_bytes()).hexdigest(),
            "mismatched_module_sha256": __import__("hashlib").sha256((output / ARTIFACT_PATHS["mismatched_module"]).read_bytes()).hexdigest(),
        }
        (output / ARTIFACT_PATHS["module_build_provenance"]).write_text(json.dumps(provenance))
        log = output / ARTIFACT_PATHS["qemu_log"]
        log.write_text("module_probe_kernel_release=6.8.0-155-generic\n" + "\n".join(GUEST_MARKERS))
        artifacts = {
            name: {
                "path": relative,
                "sha256": __import__("hashlib").sha256((output / relative).read_bytes()).hexdigest(),
                "size_bytes": (output / relative).stat().st_size,
            }
            for name, relative in ARTIFACT_PATHS.items()
        }
        report = {
            "report_version": 2,
            "classification": "development-only",
            "qualification": "none",
            "result": "passed",
            "kernel_release": "6.8.0-155-generic",
            "matching_vermagic": "6.8.0-155-generic SMP preempt mod_unload modversions ",
            "mismatched_vermagic": "6.8.0-151-generic SMP preempt mod_unload modversions ",
            "qemu_version": "QEMU fixture",
            "qemu_cpu_model": "max",
            "guest_markers": GUEST_MARKERS,
            "limitations": LIMITATIONS,
            "artifacts": artifacts,
        }
        return output, report

    def test_closed_report_and_artifact_hashes_validate(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, report = self._fixture(Path(temporary))
            self.assertIs(validate_report(report, output), report)

    def test_output_mutation_and_missing_artifact_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, report = self._fixture(Path(temporary))
            (output / ARTIFACT_PATHS["matching_module"]).write_text("mutated")
            with self.assertRaisesRegex(ValueError, "matching_module artifact"):
                validate_report(report, output)
            (output / ARTIFACT_PATHS["matching_module"]).unlink()
            with self.assertRaisesRegex(ValueError, "matching_module artifact"):
                validate_report(report, output)

    def test_matching_abi_claim_must_match_reported_kernel(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, report = self._fixture(Path(temporary))
            report["matching_vermagic"] = "6.8.0-151-generic SMP preempt mod_unload modversions "
            with self.assertRaisesRegex(ValueError, "matching module vermagic"):
                validate_report(report, output, verify_files=False)

    def test_report_cannot_promote_signer_or_transport(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, report = self._fixture(Path(temporary))
            report["qualification"] = "production-signed"
            with self.assertRaisesRegex(ValueError, "qualification=none"):
                validate_report(report, output, verify_files=False)

    def test_missing_explicit_limitations_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, report = self._fixture(Path(temporary))
            report["limitations"] = []
            with self.assertRaisesRegex(ValueError, "limitations"):
                validate_report(report, output, verify_files=False)

    def test_report_cpu_model_is_bound_to_qemu_invocation(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, report = self._fixture(Path(temporary))
            report["qemu_cpu_model"] = "qemu64"
            with self.assertRaisesRegex(ValueError, "CPU model differs"):
                validate_report(report, output)


if __name__ == "__main__":
    unittest.main()
