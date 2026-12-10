#!/usr/bin/env python3
"""Boot a generic guest and exercise QMP running/pause/resume/stop/reopen."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from qemu_vm_lifecycle import run_lifecycle, validate_report
import json


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernel", type=Path)
    parser.add_argument("busybox", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--qemu", type=Path, default=Path("/usr/bin/qemu-system-x86_64"))
    parser.add_argument("--check", action="store_true", help="validate an existing report without running a guest")
    args = parser.parse_args()
    try:
        if args.check:
            output = args.output.resolve(strict=True)
            report = json.loads((output / "qemu-vm-lifecycle-report.json").read_text(encoding="utf-8"))
            validate_report(report, output)
            print(f"valid QEMU VM lifecycle development report: {output / 'qemu-vm-lifecycle-report.json'}")
        else:
            report = run_lifecycle(args.kernel.resolve(strict=True), args.busybox.resolve(strict=True), args.qemu.resolve(strict=True), args.output.resolve())
            print(f"report_sha256={__import__('hashlib').sha256((args.output.resolve() / 'qemu-vm-lifecycle-report.json').read_bytes()).hexdigest()}")
            print(f"acceleration={report['acceleration']}")
            print(f"events={','.join(report['events'])}")
        return 0
    except (OSError, ValueError, RuntimeError, TimeoutError, json.JSONDecodeError) as error:
        print(f"{parser.prog}: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
