#!/usr/bin/env python3
"""Validate a closed development QEMU kernel-module probe report."""

import argparse
import json
from pathlib import Path

from kernel_module_probe_report import validate_report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("report", type=Path)
    parser.add_argument("--verify-files", action="store_true")
    args = parser.parse_args()
    report = json.loads(args.report.read_text(encoding="utf-8"))
    validate_report(report, args.report.resolve().parent, verify_files=args.verify_files)
    print(f"{args.report}: valid development-only module probe report; qualification=none")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
