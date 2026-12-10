#!/usr/bin/env python3
"""Write the closed report after a successful QEMU module probe."""

import argparse
import hashlib
from pathlib import Path

from kernel_module_probe_report import render_report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--kernel-release", required=True)
    parser.add_argument("--matching-vermagic", required=True)
    parser.add_argument("--mismatched-vermagic", required=True)
    parser.add_argument("--qemu-version", required=True)
    parser.add_argument("--qemu-cpu-model", required=True)
    args = parser.parse_args()
    report = render_report(
        args.output_dir.resolve(), args.kernel_release, args.matching_vermagic,
        args.mismatched_vermagic, args.qemu_version, args.qemu_cpu_model,
    )
    path = args.output_dir / "kernel-module-probe-report.json"
    print(f"report_sha256={hashlib.sha256(path.read_bytes()).hexdigest()}")
    print(f"artifact_count={len(report['artifacts'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
