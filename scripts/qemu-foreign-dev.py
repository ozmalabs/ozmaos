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
    parser.add_argument('--wayland-display', type=Path, help='Flatpak only: private frame and input directory')
    parser.add_argument('--snap-base', nargs=5, metavar=('PACK','HEAD','NAME','SNAP_ID','ASSERTIONS'))
    parser.add_argument('--flatpak-extension', action='append', default=[])
    args = parser.parse_args()
    run = runpy.run_path(str(Path(__file__).with_name('qemu-appimage-dev.py')))['run']
    base = dict(zip(('pack_path','generation','expected_name','expected_snap_id','assertions'), args.snap_base)) if args.snap_base else None
    run(args.pack, args.generation, None, args.kernel, args.busybox, foreign=(args.ecosystem, args.command, base, args.flatpak_extension),
        display_dir=args.wayland_display, wayland=args.wayland_display is not None)
    print('Disposable guest reported exit 0')
