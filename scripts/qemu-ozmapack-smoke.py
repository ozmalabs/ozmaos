#!/usr/bin/env python3
"""Development direct-kernel smoke. Supply trusted static binaries only."""
import argparse
import json
import os
import shutil
import subprocess
from pathlib import Path

from ozma_sdk import Package
from ozma_sdk.ozmapack_ro import Image, export


def build(root, args):
    for name in ('bin', 'dev', 'etc', 'proc', 'sys', 'run', 'tmp', 'var/lib/ozma'):
        (root / name).mkdir(parents=True)
    shutil.copy(args.busybox, root / 'bin/busybox')
    shutil.copy(args.reader, root / 'bin/reader')
    (root / 'bin/sh').symlink_to('busybox')
    (root / 'etc/passwd').write_text('root:x:0:0:root:/root:/bin/sh\n')
    (root / 'etc/group').write_text('root:x:0:\n')
    commands = ['''#!/bin/sh
set -e
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev || true
''']
    slots = {}
    for slot in (args.trial_slot, 'A' if args.trial_slot=='B' else 'B'):
        with Package.create(root.parent / f'{slot}.pack') as pack:
            with pack.workspace(expected=pack.head) as w, args.ozmad.open('rb') as exe:
                w.put('init', exe)
                w.put('slot', slot.encode())
            info = export(pack, root / slot, expected=pack.head, direct=['init'])
            slots[slot] = dict(pin=info['pin'], generation=pack.head)
            commands.append(f'''
if /bin/reader /{slot} {info['pin']} {pack.head} init >/run/candidate; then
    /bin/busybox chmod 755 /run/candidate
    /bin/busybox mv /run/candidate /bin/ozmad
    echo 'pack: verified {slot} {pack.head}'
    exec /bin/ozmad
fi
/bin/busybox rm -f /run/candidate
echo 'pack: rejected {slot}'
''')
    commands.append("echo 'pack: no eligible Core'\n/bin/busybox poweroff -f\n")
    (root / 'init').write_text(''.join(commands))
    (root / 'init').chmod(0o755)
    return slots


def boot(root, kernel, case, expected, timeout=14):
    archive = root.parent / 'guest.cpio'
    names = sorted(str(p.relative_to(root)) for p in root.rglob('*'))
    assert 'bin/ozmad' not in names
    with archive.open('wb') as out:
        subprocess.run(['cpio', '-o', '-H', 'newc', '--owner=0:0'], cwd=root,
                       input=('\n'.join(names)+'\n').encode(), stdout=out, check=True)
    log = root.parent / f'{case}.log'
    with log.open('wb') as out:
        try:
            subprocess.run(['qemu-system-x86_64', '-no-user-config','-sandbox',
                            'on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny',
                            '-machine', 'q35,accel=tcg', '-cpu', 'max',
                            '-m', '768', '-nic', 'none', '-display', 'none', '-serial', 'stdio',
                            '-no-reboot', '-kernel', str(kernel), '-initrd', str(archive),
                            '-append', 'console=ttyS0 panic=-1 rdinit=/init quiet'],
                           stdout=out, stderr=subprocess.STDOUT, timeout=timeout, check=True)
        except subprocess.TimeoutExpired:
            pass
    text = log.read_text(errors='replace')
    cursor = 0
    for marker in expected:
        pos = text.find(marker, cursor)
        if pos < 0:
            raise RuntimeError(f'{log}: missing {marker}')
        cursor = pos + len(marker)
    if 'Kernel panic' in text or 'supervisor failed' in text or text.count('pack: verified') != (case != 'neither'):
        raise RuntimeError(f'unexpected boot result: {log}')
    print(case, 'passed', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--timeout', type=int, choices=range(1,121), metavar='SECONDS', default=14)
    parser.add_argument('--trial-slot',choices=('A','B'),default='B')
    for arg in ('kernel', 'ozmad', 'busybox', 'reader', 'out'):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    if os.geteuid()==0:
        parser.error('run the development guest as an unprivileged account')
    os.umask(0o022)
    args.out.mkdir()
    root = args.out / 'root'
    slots = build(root, args)
    (args.out / 'slots.json').write_text(json.dumps(slots, indent=2))
    healthy = ['ozmad: supervisor role=forked-child', 'ozmad-broker: owner-UID read-only health socket ready']
    trial, fallback = slots
    boot(root, args.kernel, 'trial', [f'pack: verified {trial} ' + slots[trial]['generation'], *healthy], args.timeout)
    for slot in (trial, fallback):
        with Image(root / slot, pin=slots[slot]['pin']) as reader:
            init = reader.resolve('init')
            offset, _ = init.direct_extent((init.size - 1) // reader.block_size)
        with (root / slot).open('r+b') as image:
            image.seek(offset)
            byte = image.read(1)[0]
            image.seek(offset)
            image.write(bytes([byte ^ 1]))
        if slot == trial:
            boot(root, args.kernel, 'fallback', [f'pack: rejected {trial}', f'pack: verified {fallback} ' + slots[fallback]['generation'], *healthy], args.timeout)
    boot(root, args.kernel, 'neither', [f'pack: rejected {trial}', f'pack: rejected {fallback}', 'pack: no eligible Core'], args.timeout)


if __name__ == '__main__':
    main()
