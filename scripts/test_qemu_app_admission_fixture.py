#!/usr/bin/env python3
import json
import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scripts.qemu_app_admission_fixture import (  # noqa: E402
    QEMU_APP_LIMITS,
    QEMU_RESOURCE_BUDGET,
    REGISTERED_BUSYBOX,
    validate_fixture,
    write_native_workload_backend,
    write_resource_budget,
)


class QemuAppAdmissionFixtureTests(unittest.TestCase):
    def make_rootfs(self) -> Path:
        rootfs = Path(tempfile.mkdtemp(prefix="ozma-qemu-app-admission-"))
        ozma = rootfs / "etc/ozma"
        ozma.mkdir(parents=True)
        binary = rootfs / "bin/busybox"
        binary.parent.mkdir(parents=True)
        binary.write_bytes(b"development busybox fixture")
        binary.chmod(0o755)
        write_resource_budget(ozma / "resource-budget.json")
        write_native_workload_backend(rootfs)
        catalog = {
            "format": 1,
            "limits": QEMU_APP_LIMITS,
            "apps": [{"autostart": True} for _ in range(5)],
        }
        (ozma / "apps-v1.json").write_text(json.dumps(catalog), encoding="utf-8")
        return rootfs

    def test_positive_five_app_fixture_fits_bounded_guest_budget(self) -> None:
        rootfs = self.make_rootfs()
        shell_busybox = rootfs / "bin/busybox"
        original_bytes = shell_busybox.read_bytes()
        original_mode = shell_busybox.stat().st_mode & 0o777
        validate_fixture(rootfs)
        registered = rootfs / REGISTERED_BUSYBOX.relative_to("/")
        self.assertEqual(registered.read_bytes(), original_bytes)
        self.assertEqual(hashlib.sha256(registered.read_bytes()).hexdigest(),
                         json.loads((rootfs / "etc/ozma/workload-backend.json").read_text())["artifacts"][0]["digest"])
        self.assertEqual(registered.stat().st_mode & 0o777, 0o555)
        self.assertEqual(registered.stat().st_nlink, 1)
        self.assertFalse(os.path.samefile(shell_busybox, registered))
        self.assertEqual(shell_busybox.read_bytes(), original_bytes)
        self.assertEqual(shell_busybox.stat().st_mode & 0o777, original_mode)
        self.assertEqual(
            json.loads((rootfs / "etc/ozma/resource-budget.json").read_text()),
            QEMU_RESOURCE_BUDGET,
        )
        backend = json.loads((rootfs / "etc/ozma/workload-backend.json").read_text())
        self.assertEqual(backend["artifacts"][0]["executable"], str(REGISTERED_BUSYBOX))
        self.assertEqual(backend["artifacts"][0]["arguments"], ["sleep", "3600"])

    def test_unsafe_private_artifact_mode_or_digest_is_rejected(self) -> None:
        rootfs = self.make_rootfs()
        registered = rootfs / REGISTERED_BUSYBOX.relative_to("/")
        registered.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "mode-0555"):
            validate_fixture(rootfs)
        registered.chmod(0o555)
        backend_path = rootfs / "etc/ozma/workload-backend.json"
        backend = json.loads(backend_path.read_text())
        backend["artifacts"][0]["digest"] = "0" * 64
        backend_path.write_text(json.dumps(backend))
        with self.assertRaisesRegex(ValueError, "does not match"):
            validate_fixture(rootfs)

    def test_overcommitted_autostart_fixture_is_rejected(self) -> None:
        rootfs = self.make_rootfs()
        catalog_path = rootfs / "etc/ozma/apps-v1.json"
        catalog = json.loads(catalog_path.read_text())
        catalog["apps"] = [{"autostart": True} for _ in range(9)]
        catalog_path.write_text(json.dumps(catalog), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "exceed"):
            validate_fixture(rootfs)

    def test_single_app_catalog_smoke_fixture_fits_same_budget(self) -> None:
        rootfs = self.make_rootfs()
        catalog_path = rootfs / "etc/ozma/apps-v1.json"
        catalog = json.loads(catalog_path.read_text())
        catalog["apps"] = [{"autostart": True}]
        catalog_path.write_text(json.dumps(catalog), encoding="utf-8")
        validate_fixture(rootfs)

    def test_fixture_refuses_to_add_o1_authority_inputs(self) -> None:
        rootfs = self.make_rootfs()
        trust = rootfs / "etc/ozma/o1-runtime.json"
        trust.write_text("{}", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "must not synthesize"):
            validate_fixture(rootfs)


if __name__ == "__main__":
    unittest.main()
