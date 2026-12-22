#!/usr/bin/env python3
"""Developer-only disposable x86-64 guest for explicitly approved CLI fixtures."""
import argparse
import os
import re
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import threading
from contextlib import contextmanager

from ozma_sdk import Package
from ozma_sdk.ozmapack_appimage import stage_guest_image


SAVE = '''#!/bin/sh
set -eu -o pipefail
bb=/bin/busybox
cd /tmp/home
test -d Documents && test ! -L Documents || exit 1
count=0
total=0
exec 3<>/dev/ttyS1
echo save >&3
for file in Documents/* Documents/.[!.]* Documents/..?*; do
    test -e "$file" || test -L "$file" || continue
    test -f "$file" && test ! -L "$file" || exit 1
    name=${file#Documents/}
    case "$name" in [!a-zA-Z0-9]*|*[!a-zA-Z0-9._-]*) exit 1;; esac
    count=$((count+1))
    test "$count" -le 8 && test "${#name}" -le 64 || exit 1
    hex=$($bb head -c 16385 "$file" | $bb od -An -v -tx1 | $bb tr -d "[:space:]")
    total=$((total+${#hex}))
    test "$total" -le 32768 || exit 1
    echo "$name:$hex" >&3
done
echo . >&3
read -r -t 4 result <&3
test "$result" = committed
'''


def serve_saves(conn, checkpoint, live_mount=False):
    with conn.makefile('rb') as stream:
        while True:
            start = stream.readline(6)
            if not start:
                return
            if start != (b'sync\n' if live_mount else b'save\n'):
                raise ValueError('invalid save request')
            if live_mount:
                value = stream.readline(8195)
                if not re.fullmatch(rb'@(?:[0-9a-f]{2}){0,4096}\n', value):
                    raise ValueError('invalid settings')
                settings = bytes.fromhex(value[1:-1].decode('ascii'))
            limit = 65536 if live_mount else 16384
            rows = {}
            size = 0
            while True:
                line = stream.readline(limit * 2 + 67)
                if line == b'.\n':
                    break
                match = re.fullmatch(rb'([A-Za-z0-9][A-Za-z0-9._-]{0,63}):([0-9a-f]*)\n', line)
                if not match:
                    raise ValueError('invalid document')
                name, data = match.groups()
                size += len(data)
                if name in rows or len(rows) >= (32 if live_mount else 8) or len(data) % 2 or size > limit * 2:
                    raise ValueError('invalid document set')
                rows[name] = line
            snapshot = b''.join(rows[k] for k in sorted(rows))
            if live_mount:
                checkpoint(snapshot, settings)
            else:
                checkpoint(snapshot)
            conn.sendall(b'committed\n')


@contextmanager
def save_channel(tmp, checkpoint, live_mount=False):
    if checkpoint is None:
        yield
        return
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(Path(tmp) / 'documents.sock'))
        listener.listen(1)
        listener.settimeout(0.2)
        done = threading.Event()

        def broker():
            while not done.is_set():
                try:
                    conn, _ = listener.accept()
                except TimeoutError:
                    continue
                with conn:
                    conn.settimeout(65)
                    try:
                        serve_saves(conn, checkpoint, live_mount)
                    except (OSError, ValueError, RuntimeError, sqlite3.Error, subprocess.SubprocessError):
                        if live_mount:
                            try:
                                conn.sendall(b'rejected!\n')
                            except OSError:
                                pass
                        # Closing the channel denies the request without an acknowledgement.
                        pass
                return

        worker = threading.Thread(target=broker, name='appimage-documents')
        worker.start()
        try:
            yield
        finally:
            done.set()
            worker.join()


INIT = '''#!/bin/sh
set -eu
bb=/bin/busybox
$bb mount -t proc proc /proc
$bb mount -t devtmpfs devtmpfs /dev
$bb chmod 600 /dev/ttyS0 /dev/console
if test -x /bin/ozma-save || test -x /bin/appimage-fuse; then
    $bb stty -F /dev/ttyS1 raw -echo 115200
    $bb chmod 600 /dev/ttyS1
    if test -x /bin/ozma-save; then $bb chown 65534:65534 /dev/ttyS1; fi
fi
$bb mount -t tmpfs -o size=192m,nosuid,nodev,mode=1777 tmpfs /tmp
$bb mkdir /tmp/home
$bb chown 65534:65534 /tmp/home
if test -x /bin/appimage-fuse; then
    $bb stty -F /dev/ttyS1 min 0 time 40
    /bin/appimage-fuse &
    count=0
    until $bb grep -q ' /tmp/home fuse' /proc/mounts; do
        count=$((count+1))
        if test "$count" -gt 100; then echo 'ozma-guest: mount failed'; $bb poweroff -f; exit 1; fi
        $bb usleep 20000
    done
elif test -f /settings; then
    $bb cp -R /documents /tmp/home/Documents
    $bb chown -R 65534:65534 /tmp/home/Documents
    $bb cp /settings /tmp/home/ozma-state
    $bb chmod 600 /tmp/home/ozma-state
    $bb chown 65534:65534 /tmp/home/ozma-state
fi
$bb chmod 755 /image
echo 'ozma-guest: starting'
status=0
$bb timeout -s KILL 8 $bb su -s /bin/sh -c '
    cd /tmp/home || exit 125
    exec /bin/busybox setpriv --nnp /bin/busybox env -i PATH=/bin HOME=/tmp/home TMPDIR=/tmp /image --appimage-extract-and-run
' nobody </dev/null >/dev/null 2>&1 || status=$?
if test "$status" = 0 && test -f /settings && test ! -x /bin/appimage-fuse; then
    if encoded=$($bb timeout -s KILL 2 $bb su -s /bin/sh -c '
        set -eu -o pipefail
        cd /tmp/home
        test -d Documents && test ! -L Documents || exit 1
        count=0
        total=0
        for doc in Documents/* Documents/.[!.]* Documents/..?*; do
            test -e "$doc" || test -L "$doc" || continue
            test -f "$doc" && test ! -L "$doc" || exit 1
            name=${doc#Documents/}
            case "$name" in [!a-zA-Z0-9]*|*[!a-zA-Z0-9._-]*) exit 1;; esac
            count=$((count+1))
            test "$count" -le 8 && test "${#name}" -le 64 || exit 1
            hex=$(/bin/busybox head -c 16385 "$doc" | /bin/busybox od -An -v -tx1 | /bin/busybox tr -d "[:space:]")
            total=$((total+${#hex}))
            test "$total" -le 32768 || exit 1
            echo "ozma-doc:$name:$hex"
        done
        echo ozma-doc-end
        /bin/busybox printf "ozma-state:"
        f=/tmp/home/ozma-state
        test -f "$f" && test ! -L "$f" || exit 1
        /bin/busybox head -c 4097 "$f" | /bin/busybox od -An -v -tx1 | /bin/busybox tr -d "[:space:]"
    ' nobody </dev/null 2>/dev/null); then
        echo "$encoded"
    else
        status=125
    fi
fi
echo "ozma-guest: exit=$status"
$bb poweroff -f
'''


def run(pack_path, generation, sha256, kernel, busybox, *, installation=None, reserve=None, settings=None, documents=None, checkpoint=None, live_mount=False):
    if os.geteuid() == 0:
        raise PermissionError('run QEMU as an unprivileged user')
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / 'guest'
        for name in ('bin', 'dev', 'etc', 'proc', 'tmp'):
            (root / name).mkdir(parents=True, mode=0o755)
            (root / name).chmod(0o755)
        with Package.open(pack_path) as pack:
            stage_guest_image(pack, root / 'image', generation=generation, sha256=sha256,
                              architecture='x86_64', max_bytes=64 * 1024 * 1024)
        shutil.copyfile(busybox, root / 'bin/busybox')
        (root / 'bin/busybox').chmod(0o755)
        (root / 'bin/sh').symlink_to('busybox')
        (root / 'etc/passwd').write_text('root:x:0:0:root:/:/bin/sh\nnobody:x:65534:65534:nobody:/tmp/home:/bin/sh\n')
        (root / 'etc/group').write_text('root:x:0:\nnogroup:x:65534:\n')
        (root / 'init').write_text(INIT)
        if live_mount:
            if checkpoint is None or settings is None:
                raise ValueError('live mount requires catalog')
            helper = Path(__file__).resolve().parents[1] / 'sdk/appimage-fuse/target/x86_64-unknown-linux-musl/release/appimage-fuse'
            shutil.copyfile(helper, root / 'bin/appimage-fuse')
            (root / 'bin/appimage-fuse').chmod(0o755)
        elif checkpoint is not None:
            if len(documents or {}) > 8 or sum(map(len, (documents or {}).values())) > 16384:
                raise ValueError('document set requires --live-mount')
            (root / 'bin/ozma-save').write_text(SAVE)
            (root / 'bin/ozma-save').chmod(0o755)
        if settings is not None:
            if installation is None or len(settings) > 4096:
                raise ValueError('invalid installation settings')
            (root / 'settings').write_bytes(settings)
            (root / 'settings').chmod(0o600)
            directory = root / 'documents'
            directory.mkdir(mode=0o700)
            for name, data in (documents or {}).items():
                if not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}', name):
                    raise ValueError('unsafe document name')
                (directory / name).write_bytes(data)
        (root / 'init').chmod(0o755)
        archive = Path(tmp) / 'initrd'
        names = sorted(str(p.relative_to(root)) for p in root.rglob('*'))
        with archive.open('xb') as out:
            subprocess.run(['cpio', '--quiet', '-o', '-H', 'newc', '--owner=0:0'],
                           input=('\n'.join(names) + '\n').encode(), cwd=root, stdout=out, check=True)
        manager = Path(__file__).resolve().parents[1] / 'target/release/examples/appimage-guest'
        qemu = shutil.which('qemu-system-x86_64')
        if not qemu or not manager.is_file():
            raise RuntimeError('requires QEMU and cargo build --release -p ozmad --example appimage-guest')
        # The workload registry requires immutable, locally owned inputs.
        local_qemu = Path(tmp) / 'qemu'
        local_kernel = Path(tmp) / 'kernel'
        shutil.copyfile(qemu, local_qemu)
        shutil.copyfile(kernel, local_kernel)
        local_qemu.chmod(0o500)
        local_kernel.chmod(0o400)
        archive.chmod(0o400)
        command = [manager, local_qemu, local_kernel, archive, tmp]
        if installation is not None:
            command.append(installation)
        with save_channel(tmp, checkpoint, live_mount):
            if reserve is not None:
                receipt_args, on_stopped = reserve()
                command.extend(receipt_args)
            if live_mount:
                command.append('live-mount')
            result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, check=True)
        if reserve is not None:
            on_stopped()
        markers = [line for line in result.stdout.splitlines() if line.startswith(b'ozma-guest:')]
        if markers != [b'ozma-guest: starting', b'ozma-guest: exit=0']:
            raise RuntimeError(f'guest did not report success: {markers[:2]!r}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('pack_path', 'generation', 'sha256', 'kernel', 'busybox'):
        parser.add_argument(arg)
    parser.add_argument('--approve-dev-guest', action='store_true', required=True)
    args = vars(parser.parse_args())
    del args['approve_dev_guest']
    run(**args)
    print('AppImage development guest reported exit 0')
