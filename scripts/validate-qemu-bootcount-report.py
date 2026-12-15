#!/usr/bin/env python3
"""Validate the development QEMU trial/fallback/recovery evidence report."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any

DIGEST = re.compile(r"^[0-9a-f]{64}$")
REPORT_KEYS_V1 = {
    "report_version", "classification", "evidence_level", "qualification", "result",
    "source", "environment", "inputs", "artifacts", "phase_results", "limitations",
}
REPORT_KEYS_V2 = REPORT_KEYS_V1 | {"generation_trust"}
INPUT_KEYS = {
    "kernel", "ovmf_code", "ovmf_vars_template", "secure_boot_test_certificate",
    "systemd_boot_source", "uki_stub", "pefile_module", "ordlookup_init",
    "ordlookup_oleaut32", "ordlookup_ws2_32", "ozmad", "settings_helper", "update_selector_helper",
}
ARTIFACT_KEYS = {
    "BOOTX64.EFI", "A-active.efi", "B-trial-write.efi", "recovery-verify.efi",
    "A-active.initrd", "B-trial-write.initrd", "recovery-verify.initrd", "boot.esp",
    "esp-partition.fat", "state.ext4", "vars.fd", "after-trial1.mdir", "after-rollback.mdir",
    "loader-after-seed.conf", "seed.qemu.log", "trial1.qemu.log", "rollback.qemu.log",
    "recovery.qemu.log",
}
PHASES = [
    ("seed", "A", "revision 1, value 0x05"),
    ("trial", "B", "revision 2 committed; reply discarded before boot interruption"),
    ("fallback", "A", "revision 2, value 0x06, original receipt recovered"),
    ("recovery", "recovery", "synthetic signed health rejection recorded and reopened"),
]


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def exact_keys(value: Any, keys: set[str], label: str) -> dict[str, Any]:
    require(isinstance(value, dict), f"{label} must be an object")
    require(set(value) == keys, f"{label} keys differ: missing={sorted(keys - set(value))}, extra={sorted(set(value) - keys)}")
    return value


def validate_file_record(
    value: Any,
    label: str,
    *,
    kernel: bool = False,
    classification: str | None = None,
) -> dict[str, Any]:
    has_classification = kernel or classification is not None
    keys = {"path", "size_bytes", "sha256"} | ({"classification"} if has_classification else set())
    record = exact_keys(value, keys, label)
    require(isinstance(record["path"], str) and bool(record["path"]), f"{label}.path must be nonempty")
    require(isinstance(record["size_bytes"], int) and not isinstance(record["size_bytes"], bool) and record["size_bytes"] > 0,
            f"{label}.size_bytes must be positive")
    require(isinstance(record["sha256"], str) and DIGEST.fullmatch(record["sha256"]) is not None,
            f"{label}.sha256 must be lowercase SHA-256")
    if kernel:
        require(record["classification"] == "provisional-development-input",
                "kernel must remain classified as a provisional development input")
    if classification is not None:
        require(record["classification"] == classification, f"{label} classification is not {classification}")
    return record


def validate(report: Any) -> dict[str, Any]:
    require(isinstance(report, dict), "report must be an object")
    version = report.get("report_version")
    require(isinstance(version, int) and not isinstance(version, bool),
            "report_version must be an integer")
    if version == 1:
        report = exact_keys(report, REPORT_KEYS_V1, "report")
    elif version == 2:
        report = exact_keys(report, REPORT_KEYS_V2, "report")
        trust = exact_keys(report["generation_trust"], {"algorithm", "signer_key_id"}, "generation_trust")
        if trust["algorithm"] == "ed25519-v1":
            require(trust["signer_key_id"] is None,
                    "Ed25519 v1 must not claim an algorithm-tagged signer key ID")
        elif trust["algorithm"] == "ml-dsa-65-v1":
            require(isinstance(trust["signer_key_id"], str)
                    and re.fullmatch(r"core-gen-[0-9a-f]{64}", trust["signer_key_id"]) is not None,
                    "ML-DSA generation trust must carry a core-gen key ID")
        else:
            raise ValueError("unsupported generation algorithm policy")
    else:
        raise ValueError("unsupported report_version")
    require(report["classification"] == "development-qemu-secureboot-trial-recovery",
            "unexpected report classification")
    require(report["evidence_level"] == "guest-tested", "report must identify guest-tested evidence")
    require(report["qualification"] == "none", "development report must not claim qualification")
    require(report["result"] == "passed", "report result must be passed")

    source = exact_keys(report["source"], {"revision", "worktree_dirty", "runner"}, "source")
    require(isinstance(source["revision"], str) and re.fullmatch(r"[0-9a-f]{40,64}", source["revision"]) is not None,
            "source.revision must be a full lowercase Git object ID")
    require(isinstance(source["worktree_dirty"], bool), "source.worktree_dirty must be boolean")
    validate_file_record(source["runner"], "source.runner")

    environment = exact_keys(report["environment"], {"host", "qemu", "rustc", "cargo"}, "environment")
    for key in ("host", "rustc", "cargo"):
        require(isinstance(environment[key], str) and bool(environment[key]), f"environment.{key} must be nonempty")
    qemu = exact_keys(environment["qemu"], {"path", "size_bytes", "sha256", "version"}, "environment.qemu")
    validate_file_record({key: qemu[key] for key in ("path", "size_bytes", "sha256")}, "environment.qemu")
    require(isinstance(qemu["version"], str) and bool(qemu["version"]), "environment.qemu.version must be nonempty")

    inputs = exact_keys(report["inputs"], INPUT_KEYS, "inputs")
    for key in INPUT_KEYS:
        validate_file_record(
            inputs[key],
            f"inputs.{key}",
            kernel=(key == "kernel"),
            classification=("distro-snakeoil-public-test-certificate" if key == "secure_boot_test_certificate" else None),
        )
    artifacts = exact_keys(report["artifacts"], ARTIFACT_KEYS, "artifacts")
    for key in ARTIFACT_KEYS:
        validate_file_record(artifacts[key], f"artifacts.{key}")

    phases = report["phase_results"]
    require(isinstance(phases, list) and len(phases) == len(PHASES), "phase_results must contain four ordered phases")
    for index, ((phase, slot, content), actual) in enumerate(zip(PHASES, phases, strict=True)):
        actual = exact_keys(actual, {"phase", "slot", "settings", "result"} if phase != "recovery" else
                            {"phase", "slot", "update_outcome", "result"}, f"phase_results[{index}]")
        require(actual["phase"] == phase and actual["slot"] == slot and actual["result"] == "passed",
                f"phase_results[{index}] has unexpected phase, slot, or result")
        field = "update_outcome" if phase == "recovery" else "settings"
        require(actual[field] == content, f"phase_results[{index}].{field} does not match the expected transition")

    limitations = report["limitations"]
    require(isinstance(limitations, list) and len(limitations) >= 3 and
            all(isinstance(value, str) and value for value in limitations),
            "limitations must explicitly describe development evidence boundaries")
    return report


def verify_files(report: dict[str, Any], report_dir: Path | None = None) -> None:
    records = [report["source"]["runner"], report["environment"]["qemu"]]
    records.extend(report["inputs"].values())
    records.extend(report["artifacts"].values())
    for record in records:
        path = Path(record["path"])
        if not path.is_absolute() and report_dir is not None:
            path = report_dir / path
        require(path.is_file(), f"evidence file is missing: {path}")
        require(path.stat().st_size == record["size_bytes"], f"evidence file size differs: {path}")
        hasher = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                hasher.update(chunk)
        digest = hasher.hexdigest()
        require(digest == record["sha256"], f"evidence file digest differs: {path}")

    if report["report_version"] == 2:
        expected_trust = report["generation_trust"]
        algorithm_lines: list[str] = []
        for name in ("seed.qemu.log", "recovery.qemu.log"):
            record = report["artifacts"][name]
            path = Path(record["path"])
            if not path.is_absolute() and report_dir is not None:
                path = report_dir / path
            lines = [
                line for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
                if line.startswith("update-selector-algorithm=")
            ]
            require(len(lines) == 1, f"{name} must contain one explicit generation algorithm record")
            algorithm_lines.extend(lines)
        require(algorithm_lines[0] == algorithm_lines[1],
                "seed and recovery generation algorithm records differ")
        line = algorithm_lines[0]
        if expected_trust["algorithm"] == "ed25519-v1":
            require(line == "update-selector-algorithm=ed25519-v1",
                    "Ed25519 generation policy differs from guest selector evidence")
        else:
            match = re.fullmatch(
                r"update-selector-algorithm=ml-dsa-65-v1 generation-key-id=(core-gen-[0-9a-f]{64})",
                line,
            )
            require(match is not None and match.group(1) == expected_trust["signer_key_id"],
                    "ML-DSA generation trust differs from guest selector evidence")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--verify-files", action="store_true", help="rehash every referenced input and artifact")
    args = parser.parse_args()
    try:
        report = validate(json.loads(args.report.read_text(encoding="utf-8")))
        if args.verify_files:
            verify_files(report, args.report.resolve().parent)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        raise SystemExit(f"{args.report}: {error}") from error
    print(f"{args.report}: valid 3A provisional guest report; qualification=none")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
