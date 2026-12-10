#!/usr/bin/env python3
"""Stage provisional kernel/module/helper inputs and write their manifest."""

import argparse
from pathlib import Path

from kernel_payload_manifest import render_manifest


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--module", type=Path, required=True)
    parser.add_argument("--helper", type=Path, required=True)
    parser.add_argument("--runner", type=Path, required=True)
    args = parser.parse_args()
    render_manifest(
        args.output_dir,
        args.kernel,
        args.module,
        args.helper,
        ["A", "B", "recovery"],
        runner=args.runner,
    )
    print(args.output_dir / "kernel-enabled-image-manifest.json")


if __name__ == "__main__":
    main()
