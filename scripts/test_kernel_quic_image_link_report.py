import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from kernel_payload_manifest import OUTPUT_ARTIFACTS, render_manifest
from kernel_quic_image_link_report import (
    LIMITATIONS as LINK_LIMITATIONS,
    REPORT_NAME,
    create_bundle,
    validate,
)
from qemu_kernel_quic_candidate_report import (
    CANDIDATE_COMMIT,
    CANDIDATE_URL,
    GUEST_MARKERS,
    render_report,
    sha256,
)


class KernelQuicImageLinkReportTests(unittest.TestCase):
    def _fixture(self, root: Path):
        candidate = root / "candidate"
        candidate.mkdir()
        inputs = candidate / "inputs"
        inputs.mkdir()
        data = {
            "provisional-vmlinuz": b"provisional kernel",
            "quic.ko": b"runtime-tested quic module",
            "busybox": b"busybox helper",
            "libquic.so.1.0.0": b"development libquic",
            "quic-uapi.h": b"development quic uapi",
            "e1000.ko": b"guest e1000 module",
            "udp_tunnel.ko": b"guest udp tunnel module",
            "ip6_udp_tunnel.ko": b"guest ipv6 udp tunnel module",
            "authenticated-client-handshake.patch": b"quic_client_authenticated_handshake\n",
            "configure-ac.patch": b"OZMA_QUIC_KERNEL_MODULES\n",
            "candidate-source.tar.gz": b"candidate source archive",
        }
        for name, contents in data.items():
            (inputs / name).write_bytes(contents)

        output_data = {
            "build-provenance.json": "",
            "initramfs.cpio": "initramfs",
            "qemu-invocation.txt": (
                "machine=q35,accel=tcg\ncpu_model=max\nmemory_mib=768\ncpus=2\n"
                "kernel_release=6.8.0-provisional\nqemu_version=QEMU fixture\n"
                "peer_mode=same-guest-loopback\n"
            ),
            "qemu.log": "quic_peer_kernel_release=6.8.0-provisional\n" + "\n".join(GUEST_MARKERS),
        }
        for name, contents in output_data.items():
            (candidate / name).write_text(contents)

        runtime_helper = candidate / "root/libquic/libquic.so.1.0.0"
        runtime_helper.parent.mkdir(parents=True)
        runtime_helper.write_bytes(data["libquic.so.1.0.0"])
        (runtime_helper.parent / "libquic.so.1").symlink_to("libquic.so.1.0.0")
        (runtime_helper.parent / "libquic.so").symlink_to("libquic.so.1.0.0")

        provenance = {
            "candidate_commit": CANDIDATE_COMMIT,
            "kernel_release": "6.8.0-provisional",
            "headers_release": "6.8.0-provisional",
            "configure_patch_sha256": sha256(inputs / "configure-ac.patch"),
            "authenticated_handshake_patch_sha256": sha256(
                inputs / "authenticated-client-handshake.patch"
            ),
            "authenticated_handshake_symbol": "quic_client_authenticated_handshake",
            "authenticated_handshake_helper_sha256": sha256(inputs / "libquic.so.1.0.0"),
            "module_signer": "",
            "guest_module_sha256": {
                name: sha256(inputs / name)
                for name in ("e1000.ko", "udp_tunnel.ko", "ip6_udp_tunnel.ko")
            },
        }
        (candidate / "build-provenance.json").write_text(json.dumps(provenance))
        render_report(candidate, "6.8.0-provisional", "QEMU fixture", "max")

        image = root / "image"
        image.mkdir()
        for key, filename in OUTPUT_ARTIFACTS.items():
            if key.startswith("qemu_log_"):
                slot = key.removeprefix("qemu_log_")
                text = (
                    f"secureboot-state=1\nkernel-payload=present\n"
                    f"ozmaos-secureboot-selected-slot={slot}\n"
                    if slot in ("A", "B", "recovery")
                    else "Access Denied\n"
                )
                (image / filename).write_text(text)
            elif key.endswith("_log"):
                (image / filename).write_text("Access Denied\n")
            else:
                (image / filename).write_text(f"UKI artifact {key}")
        runner = root / "image-runner.sh"
        runner.write_text("fixture runner")
        render_manifest(
            image,
            inputs / "provisional-vmlinuz",
            inputs / "quic.ko",
            inputs / "busybox",
            ["A", "B", "recovery"],
            runner,
        )
        return candidate, image

    def test_creation_closes_candidate_and_secure_boot_image_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            candidate, image = self._fixture(Path(temporary))
            report_path = create_bundle(candidate, image)
            report = json.loads(report_path.read_text())
            self.assertEqual(report_path.name, REPORT_NAME)
            self.assertIs(validate(report, image), report)
            self.assertEqual(report["candidate_source_url"], CANDIDATE_URL)
            self.assertEqual(report["classification"], "development-only")
            self.assertEqual(report["qualification"], "none")
            self.assertFalse(report["module_loaded_in_uki_guests"])
            self.assertEqual(report["secure_boot_slots"], ["A", "B", "recovery"])
            self.assertEqual(report["limitations"], LINK_LIMITATIONS)

    def test_validation_rejects_changed_linked_module_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            candidate, image = self._fixture(Path(temporary))
            report = json.loads(create_bundle(candidate, image).read_text())
            report["quic_module_sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "linked quic_module_sha256"):
                validate(report, image)

    def test_validation_rechecks_bundled_runtime_and_image_artifacts(self):
        with tempfile.TemporaryDirectory() as temporary:
            candidate, image = self._fixture(Path(temporary))
            report_path = create_bundle(candidate, image)
            changed_module = image / "candidate-evidence/inputs/quic.ko"
            changed_module.write_bytes(b"changed after linking")
            with self.assertRaisesRegex(ValueError, "artifact is missing or changed: inputs/quic.ko"):
                validate(json.loads(report_path.read_text()), image)

    def test_cli_validate_accepts_only_image_directory_positionally(self):
        with tempfile.TemporaryDirectory() as temporary:
            candidate, image = self._fixture(Path(temporary))
            create_bundle(candidate, image)
            result = subprocess.run(
                [sys.executable, "scripts/kernel_quic_image_link_report.py", "--validate", str(image)],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("qualification=none", result.stdout)


if __name__ == "__main__":
    unittest.main()
