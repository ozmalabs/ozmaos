#!/usr/bin/env python3
"""Require packaged static executables to match the selected dev profile."""

from __future__ import annotations

import json
import pathlib
import struct
import sys

ELF_FORMATS = {
    "x86_64": {"class": 2, "data": 1, "machine": 62},
    "aarch64": {"class": 2, "data": 1, "machine": 183},
}


def read_profile_architecture(profile_path: pathlib.Path) -> str:
    profile = json.loads(profile_path.read_text(encoding="utf-8"))
    if profile.get("profile_version") != 1:
        raise ValueError("unsupported development profile version")
    architecture = profile.get("architecture")
    if architecture not in ELF_FORMATS:
        raise ValueError(f"unsupported ELF architecture in profile: {architecture!r}")
    return architecture


def validate_elf_architecture(binary_path: pathlib.Path, architecture: str) -> None:
    expected = ELF_FORMATS.get(architecture)
    if expected is None:
        raise ValueError(f"unsupported ELF architecture: {architecture!r}")
    header = binary_path.read_bytes()[:64]
    if len(header) < 20 or header[:4] != b"\x7fELF":
        raise ValueError(f"{binary_path}: not a complete ELF header")
    if header[4] != expected["class"]:
        raise ValueError(f"{binary_path}: ELF class does not match {architecture}")
    if header[5] != expected["data"]:
        raise ValueError(f"{binary_path}: ELF byte order does not match {architecture}")
    byte_order = "<" if header[5] == 1 else ">"
    machine = struct.unpack_from(f"{byte_order}H", header, 18)[0]
    if machine != expected["machine"]:
        raise ValueError(f"{binary_path}: ELF machine {machine} does not match {architecture}")


def main(args: list[str]) -> int:
    if len(args) != 4:
        print(
            "Usage: validate-dev-elf-architecture.py PROFILE.json EXECUTABLE...",
            file=sys.stderr,
        )
        return 2
    try:
        profile = pathlib.Path(args[1])
        architecture = read_profile_architecture(profile)
        for binary in map(pathlib.Path, args[2:]):
            validate_elf_architecture(binary, architecture)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"development ELF architecture check failed: {error}", file=sys.stderr)
        return 1
    print(f"elf_architecture={architecture} executables={len(args) - 2}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
