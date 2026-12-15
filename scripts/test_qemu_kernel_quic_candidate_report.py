import tempfile
import unittest
from pathlib import Path

from qemu_kernel_quic_candidate_report import (
    CANDIDATE_COMMIT,
    CANDIDATE_URL,
    GUEST_MARKERS,
    LEGACY_LIMITATIONS,
    LIMITATIONS,
    REQUIRED_GUEST_MODULES,
    expected_artifact_paths,
    validate_report,
    validate_runtime_helper_aliases,
)


class RuntimeHelperAliasTests(unittest.TestCase):
    def test_runtime_helper_has_soname_and_unversioned_linker_aliases(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            helper_dir = root / "root/libquic"
            helper_dir.mkdir(parents=True)
            (helper_dir / "libquic.so.1.0.0").write_bytes(b"libquic helper")
            (helper_dir / "libquic.so.1").symlink_to("libquic.so.1.0.0")
            (helper_dir / "libquic.so").symlink_to("libquic.so.1.0.0")

            validate_runtime_helper_aliases(root)

    def test_report_v4_requires_guest_modules_in_digest_closure(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            inputs = root / "inputs"
            inputs.mkdir()
            (inputs / "authenticated-client-handshake.patch").write_text(
                "quic_client_authenticated_handshake"
            )
            paths = expected_artifact_paths(root, 4)
            report = {
                "report_version": 4,
                "classification": "development-only",
                "qualification": "none",
                "result": "passed",
                "candidate_source_url": CANDIDATE_URL,
                "candidate_commit": CANDIDATE_COMMIT,
                "kernel_release": "6.8.0-provisional",
                "qemu_version": "QEMU fixture",
                "qemu_cpu_model": "max",
                "peer_mode": "same-guest-loopback",
                "guest_markers": GUEST_MARKERS,
                "limitations": LIMITATIONS,
                "artifacts": {
                    relative: {"sha256": "0" * 64, "size_bytes": 1}
                    for relative in paths
                },
            }
            with self.assertRaisesRegex(ValueError, "guest kernel modules are missing"):
                validate_report(report, root, verify_files=False)

            for relative in REQUIRED_GUEST_MODULES:
                (root / relative).write_bytes(b"module bytes")
            helper = root / "root/libquic"
            helper.mkdir(parents=True)
            (helper / "libquic.so.1.0.0").write_bytes(b"helper")
            (helper / "libquic.so.1").symlink_to("libquic.so.1.0.0")
            (helper / "libquic.so").symlink_to("libquic.so.1.0.0")
            paths = expected_artifact_paths(root, 4)
            report["artifacts"] = {
                relative: {"sha256": "0" * 64, "size_bytes": 1}
                for relative in paths
            }
            validate_report(report, root, verify_files=False)

    def test_missing_unversioned_linker_alias_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            helper_dir = root / "root/libquic"
            helper_dir.mkdir(parents=True)
            (helper_dir / "libquic.so.1.0.0").write_bytes(b"libquic helper")
            (helper_dir / "libquic.so.1").symlink_to("libquic.so.1.0.0")

            with self.assertRaisesRegex(ValueError, "root/libquic/libquic.so"):
                validate_runtime_helper_aliases(root)

    def test_wrong_soname_target_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            helper_dir = root / "root/libquic"
            helper_dir.mkdir(parents=True)
            (helper_dir / "libquic.so.1.0.0").write_bytes(b"libquic helper")
            (helper_dir / "libquic.so.1").symlink_to("missing.so")
            (helper_dir / "libquic.so").symlink_to("libquic.so.1.0.0")

            with self.assertRaisesRegex(ValueError, "root/libquic/libquic.so.1"):
                validate_runtime_helper_aliases(root)

    def test_closed_v1_and_v2_reports_remain_accepted(self):
        for version in (1, 2):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                inputs = root / "inputs"
                inputs.mkdir()
                if version == 2:
                    (inputs / "authenticated-client-handshake.patch").write_text(
                        "quic_client_authenticated_handshake"
                    )
                paths = expected_artifact_paths(root, version)
                artifacts = {
                    relative: {"sha256": "0" * 64, "size_bytes": 1}
                    for relative in paths
                }
                report = {
                    "report_version": version,
                    "classification": "development-only",
                    "qualification": "none",
                    "result": "passed",
                    "candidate_source_url": CANDIDATE_URL,
                    "candidate_commit": CANDIDATE_COMMIT,
                    "kernel_release": "6.8.0-provisional",
                    "qemu_version": "QEMU fixture",
                    "qemu_cpu_model": "max",
                    "peer_mode": "same-guest-loopback",
                    "guest_markers": GUEST_MARKERS,
                    "limitations": LEGACY_LIMITATIONS if version == 1 else LIMITATIONS,
                    "artifacts": artifacts,
                }

                validate_report(report, root, verify_files=False)


if __name__ == "__main__":
    unittest.main()
