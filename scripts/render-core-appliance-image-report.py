#!/usr/bin/env python3
"""Prepare and validate evidence for the provisional Core Appliance image slice."""

import argparse
import subprocess
from pathlib import Path

from core_appliance_image_report import prepare_output, render_report


def main() -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="operation", required=True)
    prepare = subparsers.add_parser("prepare")
    prepare.add_argument("--root", type=Path, required=True)
    prepare.add_argument("--output", type=Path, required=True)
    prepare.add_argument("--kernel", type=Path, required=True)
    prepare.add_argument("--ozmad", type=Path, required=True)
    prepare.add_argument("--busybox", type=Path, required=True)
    prepare.add_argument("--qemu", type=Path, required=True)
    render = subparsers.add_parser("render")
    render.add_argument("--output", type=Path, required=True)
    render.add_argument("--qemu", type=Path, required=True)
    args = parser.parse_args()
    if args.operation == "prepare":
        prepare_output(args.output.resolve(), args.root.resolve(), args.kernel, args.ozmad, args.busybox, args.qemu)
    else:
        qemu = args.qemu.resolve(strict=True)
        version = subprocess.run(
            [str(qemu), "--version"], check=True, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True,
        ).stdout.splitlines()[0]
        report = render_report(args.output.resolve(), qemu, version)
        print(f"report_sha256={__import__('hashlib').sha256((args.output / 'core-appliance-image-report.json').read_bytes()).hexdigest()}")
        print(f"artifact_count={len(report['artifacts'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
