#!/usr/bin/env python3
"""Launch a trusted pinned development command in a grant-free disposable VM."""
import argparse
from pathlib import Path
import runpy

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ecosystem', choices=['flatpak', 'snap'])
    for name in ('pack', 'generation', 'command', 'kernel', 'busybox'):
        parser.add_argument(name)
    parser.add_argument('--approve-dev-guest', action='store_true', required=True)
    args = parser.parse_args()
    run = runpy.run_path(str(Path(__file__).with_name('qemu-appimage-dev.py')))['run']
    run(args.pack, args.generation, None, args.kernel, args.busybox, foreign=(args.ecosystem, args.command))
    print('Disposable guest reported exit 0')
