#!/usr/bin/env python3
"""Render and validate closed evidence for the Core Edge base-image scaffold."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys

from core_edge_image_report import render_report, validate_report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--check", action="store_true", help="validate an existing report without rewriting it")
    args = parser.parse_args()
    try:
        output = args.output_dir.resolve(strict=True)
        qemu = args.qemu.resolve(strict=True)
        report_path = output / "core-edge-image-report.json"
        if args.check:
            report = json.loads(report_path.read_text(encoding="utf-8"))
            validate_report(report, output)
            print(f"valid Core Edge development report: {report_path}")
        else:
            report = render_report(output)
            print(f"report_sha256={__import__('hashlib').sha256(report_path.read_bytes()).hexdigest()}")
            print(f"artifact_count={len(report['artifacts'])}")
        qemu_version = subprocess.run(
            [str(qemu), "--version"], check=True, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        ).stdout.splitlines()[0]
        print(f"qemu_version={qemu_version}")
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError, subprocess.SubprocessError) as error:
        print(f"{parser.prog}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
