#!/usr/bin/env python3
"""Capability probe for the isolated vhost-user virgl path."""

import argparse
import shutil
import sys
from pathlib import Path

from isolated_virgl import renderer_command


def probe(binary, node):
    executable = shutil.which(binary)
    if not executable:
        raise RuntimeError("vhost-user-gpu executable is not installed")
    # Validate interface without creating a socket or touching the device.
    renderer_command(executable, node, Path("/tmp/ozma-probe.sock"))
    return executable


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--renderer", default="/usr/lib/qemu/vhost-user-gpu")
    parser.add_argument("--render-node", required=True)
    args = parser.parse_args()
    try:
        print(probe(args.renderer, args.render_node))
        return 0
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"isolated virgl unsupported: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
