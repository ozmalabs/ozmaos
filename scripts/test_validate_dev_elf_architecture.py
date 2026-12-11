"""Tests for the development initramfs ELF architecture gate."""

from __future__ import annotations

import importlib.util
import json
import pathlib
import struct
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "validate_dev_elf_architecture", ROOT / "scripts/validate-dev-elf-architecture.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(MODULE)


def elf_header(machine: int = 62, elf_class: int = 2, byte_order: int = 1) -> bytes:
    data = bytearray(64)
    data[:4] = b"\x7fELF"
    data[4] = elf_class
    data[5] = byte_order
    data[6] = 1
    struct.pack_into("<H", data, 16, 2)
    struct.pack_into("<H", data, 18, machine)
    struct.pack_into("<I", data, 20, 1)
    struct.pack_into("<H", data, 52, 64 if elf_class == 2 else 52)
    return bytes(data)


class DevelopmentElfArchitectureTests(unittest.TestCase):
    def test_accepts_x86_64_executables_for_qemu_profile(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            profile = directory / "qemu-dev.json"
            profile.write_text(
                json.dumps({"profile_version": 1, "architecture": "x86_64"}),
                encoding="utf-8",
            )
            architecture = MODULE.read_profile_architecture(profile)
            for name in ("ozmad", "busybox"):
                binary = directory / name
                binary.write_bytes(elf_header())
                MODULE.validate_elf_architecture(binary, architecture)

    def test_rejects_wrong_elf_machine(self):
        with tempfile.TemporaryDirectory() as temporary:
            binary = pathlib.Path(temporary) / "ozmad"
            binary.write_bytes(elf_header(machine=183))
            with self.assertRaisesRegex(ValueError, "machine 183 does not match x86_64"):
                MODULE.validate_elf_architecture(binary, "x86_64")

    def test_rejects_wrong_class_and_byte_order(self):
        with tempfile.TemporaryDirectory() as temporary:
            binary = pathlib.Path(temporary) / "ozmad"
            binary.write_bytes(elf_header(elf_class=1))
            with self.assertRaisesRegex(ValueError, "class does not match"):
                MODULE.validate_elf_architecture(binary, "x86_64")
            binary.write_bytes(elf_header(byte_order=2))
            with self.assertRaisesRegex(ValueError, "byte order does not match"):
                MODULE.validate_elf_architecture(binary, "x86_64")

    def test_rejects_non_elf_and_truncated_headers(self):
        with tempfile.TemporaryDirectory() as temporary:
            binary = pathlib.Path(temporary) / "ozmad"
            binary.write_bytes(b"not an ELF")
            with self.assertRaisesRegex(ValueError, "not a complete ELF"):
                MODULE.validate_elf_architecture(binary, "x86_64")
            binary.write_bytes(b"\x7fELF" + bytes(10))
            with self.assertRaisesRegex(ValueError, "not a complete ELF"):
                MODULE.validate_elf_architecture(binary, "x86_64")

    def test_rejects_profile_without_supported_architecture(self):
        with tempfile.TemporaryDirectory() as temporary:
            profile = pathlib.Path(temporary) / "profile.json"
            profile.write_text(
                json.dumps({"profile_version": 1, "architecture": "riscv64"}),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "unsupported ELF architecture"):
                MODULE.read_profile_architecture(profile)


if __name__ == "__main__":
    unittest.main()
