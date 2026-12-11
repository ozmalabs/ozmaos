import json
import tempfile
import unittest
from pathlib import Path

from scripts.kernel_image_module_link_report import render, validate
from scripts.kernel_module_probe_report import (
    ARTIFACT_PATHS as PROBE_ARTIFACTS,
    GUEST_MARKERS,
    render_report,
)
from scripts.kernel_payload_manifest import OUTPUT_ARTIFACTS, render_manifest


class KernelImageModuleLinkReportTests(unittest.TestCase):
    def _fixture(self, root: Path):
        source = root / "source"
        source.mkdir()
        sources = {}
        for name, payload in {
            "kernel": b"provisional kernel bytes",
            "module": b"unsigned matching test module bytes",
            "helper": b"busybox helper bytes",
            "runner": b"image runner bytes",
        }.items():
            path = source / name
            path.write_bytes(payload)
            sources[name] = path

        image_dir = root / "image"
        image_dir.mkdir()
        for key, filename in OUTPUT_ARTIFACTS.items():
            if key.startswith("qemu_log_"):
                slot = key.removeprefix("qemu_log_")
                image_text = (
                    f"secureboot-state=1\nkernel-payload=present\n"
                    f"ozmaos-secureboot-selected-slot={slot}\n"
                    if slot in {"A", "B", "recovery"}
                    else "Access Denied\n"
                )
                (image_dir / filename).write_text(image_text)
            elif key.endswith("_log"):
                (image_dir / filename).write_text("Access Denied\n")
            else:
                (image_dir / filename).write_text(f"{key} image bytes")
        render_manifest(
            image_dir,
            sources["kernel"],
            sources["module"],
            sources["helper"],
            ["A", "B", "recovery"],
            runner=sources["runner"],
        )

        probe_dir = root / "probe"
        probe_dir.mkdir()
        for key, relative in PROBE_ARTIFACTS.items():
            target = probe_dir / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            if key == "kernel":
                target.write_bytes(sources["kernel"].read_bytes())
            elif key == "matching_module":
                target.write_bytes(sources["module"].read_bytes())
            elif key == "mismatched_module":
                target.write_bytes(b"different unsigned test module bytes")
            elif key == "module_build_provenance":
                target.write_text("{}")
            elif key == "qemu_invocation":
                target.write_text("machine=q35,accel=tcg\ncpu_model=max\nmemory_mib=768\ncpus=2\n")
            elif key == "qemu_log":
                target.write_text(
                    "module_probe_kernel_release=6.8.0-provisional\n"
                    + "\n".join(GUEST_MARKERS)
                    + "\n"
                )
            else:
                target.write_bytes(f"probe artifact {key}".encode())

        from scripts.kernel_module_probe_report import sha256

        provenance = {
            "matching_headers_release": "6.8.0-provisional",
            "mismatched_headers_release": "6.8.0-other",
            "matching_module_symvers_sha256": sha256(probe_dir / PROBE_ARTIFACTS["module_build_provenance"]),
            "mismatched_module_symvers_sha256": sha256(probe_dir / PROBE_ARTIFACTS["module_build_provenance"]),
            "matching_module_layout_crc": "0x12345678",
            "mismatched_module_layout_crc": "0x87654321",
            "matching_module_sha256": sha256(probe_dir / PROBE_ARTIFACTS["matching_module"]),
            "mismatched_module_sha256": sha256(probe_dir / PROBE_ARTIFACTS["mismatched_module"]),
            "kernel_release": "6.8.0-provisional",
            "matching_vermagic": "6.8.0-provisional SMP modversions ",
            "mismatched_vermagic": "6.8.0-other SMP modversions ",
        }
        (probe_dir / PROBE_ARTIFACTS["module_build_provenance"]).write_text(
            json.dumps(provenance)
        )
        render_report(
            probe_dir,
            "6.8.0-provisional",
            provenance["matching_vermagic"],
            provenance["mismatched_vermagic"],
            "QEMU test fixture",
            "max",
        )
        return image_dir, probe_dir

    def test_closed_reports_link_the_exact_kernel_and_module_payloads(self):
        with tempfile.TemporaryDirectory() as temporary:
            image_dir, probe_dir = self._fixture(Path(temporary))
            report = render(image_dir, probe_dir)
            validate(report, image_dir, probe_dir)
            self.assertEqual(report["classification"], "development-only")
            self.assertEqual(report["qualification"], "none")
            self.assertEqual(report["limitations"], [
                "Secure Boot UKI guests verify payload presence; the unsigned module is not loaded inside those guests",
                "The matching module is loaded and unloaded only in the separate direct-QEMU loader probe without module signer-policy qualification",
                "This joins one provisional kernel and module build tuple only; general ABI, QUIC/UAPI, production trust, and hardware qualification remain open",
            ])

    def test_report_rejects_a_different_packaged_module_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            image_dir, probe_dir = self._fixture(Path(temporary))
            report = render(image_dir, probe_dir)
            report["matching_module_sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "linked matching_module_sha256"):
                validate(report, image_dir, probe_dir)

    def test_report_revalidates_source_bundle_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            image_dir, probe_dir = self._fixture(Path(temporary))
            report = render(image_dir, probe_dir)
            module_path = image_dir / "inputs/module"
            module_path.write_bytes(b"replaced module")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                validate(report, image_dir, probe_dir)


if __name__ == "__main__":
    unittest.main()
