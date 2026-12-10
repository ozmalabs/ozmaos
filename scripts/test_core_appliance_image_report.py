import json
import tempfile
import unittest
from pathlib import Path

from scripts.core_appliance_image_report import (
    ARTIFACT_PATHS,
    FAMILY_ID,
    GUEST_MARKERS,
    PROFILE_ID,
    prepare_output,
    render_report,
    sha256,
    validate_report,
)


ROOT = Path(__file__).resolve().parents[1]


class CoreApplianceImageReportTests(unittest.TestCase):
    def _fixture(self, root: Path) -> tuple[Path, Path, dict]:
        output = root / "evidence"
        output.mkdir()
        kernel = root / "kernel"
        ozmad = root / "ozmad"
        busybox = root / "busybox"
        qemu = Path(__import__("sys").executable)
        for path, data in ((kernel, b"kernel fixture"), (ozmad, b"ozmad fixture"), (busybox, b"busybox fixture")):
            path.write_bytes(data)
        prepare_output(output, ROOT, kernel, ozmad, busybox, qemu)
        guest = output / "guest"
        for name, contents in (
            ("initramfs.cpio", b"cpio image"),
            ("initramfs.cpio.gz", b"gzip image"),
            ("ozmaos-dev-initramfs.spdx.json", b"{}\n"),
        ):
            (guest / name).write_bytes(contents)
        qemu_log = guest / "qemu.log"
        qemu_log.write_text("\n".join(GUEST_MARKERS) + "\n")
        provenance = {
            "classification": "development-only",
            "qualification": "none",
            "inputs": {
                name: {"sha256": sha256(output / ARTIFACT_PATHS[name])}
                for name in ("kernel", "ozmad", "busybox")
            },
            "outputs": {
                name: {"sha256": sha256(guest / name)}
                for name in ("initramfs.cpio", "initramfs.cpio.gz")
            },
        }
        provenance_path = guest / "provenance.json"
        provenance_path.write_text(json.dumps(provenance))
        boot_report = {
            "result": "passed",
            "qualification": "none",
            "kernel_sha256": provenance["inputs"]["kernel"]["sha256"],
            "provenance_sha256": sha256(provenance_path),
            "guest_log": {"sha256": sha256(qemu_log)},
        }
        (guest / "boot-report.json").write_text(json.dumps(boot_report))
        report = render_report(output, qemu, "QEMU fixture")
        return output, qemu, report

    def test_render_and_reopen_validate_closed_guest_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, _, report = self._fixture(Path(temporary))
            validate_report(report, output)
            self.assertEqual(report["family_id"], FAMILY_ID)
            self.assertEqual(report["profile_id"], PROFILE_ID)
            self.assertEqual(len(report["artifacts"]), len(ARTIFACT_PATHS))
            reopened = json.loads((output / "core-appliance-image-report.json").read_text())
            validate_report(reopened, output)

    def test_output_digest_mutation_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, _, report = self._fixture(Path(temporary))
            (output / ARTIFACT_PATHS["initramfs_gzip"]).write_bytes(b"changed image")
            with self.assertRaisesRegex(ValueError, "initramfs_gzip artifact"):
                validate_report(report, output)

    def test_missing_output_artifact_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, _, report = self._fixture(Path(temporary))
            (output / ARTIFACT_PATHS["qemu_log"]).unlink()
            with self.assertRaisesRegex(ValueError, "qemu_log artifact"):
                validate_report(report, output)

    def test_unqualified_kernel_capability_cannot_be_promoted(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, _, _ = self._fixture(Path(temporary))
            capability_path = output / ARTIFACT_PATHS["capability_manifest"]
            capabilities = json.loads(capability_path.read_text())
            for capability in capabilities["capabilities"]:
                if capability["id"] == "kernel-and-image-inputs":
                    capability["status"] = "supported"
            capability_path.write_text(json.dumps(capabilities))
            with self.assertRaisesRegex(ValueError, "must remain unknown"):
                self._fixture_with_changed_capabilities(output)

    def _fixture_with_changed_capabilities(self, output: Path) -> None:
        from scripts.core_appliance_image_report import _validate_family_declarations

        _validate_family_declarations(output)


if __name__ == "__main__":
    unittest.main()
