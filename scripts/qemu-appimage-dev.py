#!/usr/bin/env python3
"""Developer-only disposable x86-64 guest for explicitly approved CLI fixtures."""
import argparse
import json
import os
import re
import runpy
from pathlib import Path
import shutil
import socket
import stat
import sqlite3
import subprocess
import sys
import tempfile
import threading
from contextlib import contextmanager, nullcontext

from ozma_sdk import Package
from ozma_sdk.ozmapack_appimage import stage_guest_image

graphics = runpy.run_path(str(Path(__file__).with_name('appimage_graphics.py')))


class GuestExit(RuntimeError):
    def __init__(self, code):
        self.code = code
        super().__init__(f'guest did not report success: exit={code}')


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


SHARE_SAVE = '''#!/bin/sh
set -eu -o pipefail
bb=/bin/busybox
id=${1-}
case "$id" in *[!0-9a-f]*|'') exit 1;; esac
test "${#id}" = 32 || exit 1
file=/Shared/$id
test -f "$file" && test ! -L "$file" || exit 1
hex=$($bb head -c 262145 "$file" | $bb od -An -v -tx1 | $bb tr -d "[:space:]")
test "${#hex}" -le 524288 || exit 1
exec 3<>/dev/ttyS2
echo "$id:$hex" >&3
read -r -t 4 result <&3
test "$result" = committed
'''


SHARE_REFRESH = '''#!/bin/sh
set -eu -o pipefail
bb=/bin/busybox
id=${1-}
case "$id" in *[!0-9a-f]*|'') exit 1;; esac
test "${#id}" = 32 || exit 1
file=/Shared/$id
test -f "$file" && test ! -L "$file" || exit 1
exec 3<>/dev/ttyS2
echo "refresh:$id" >&3
IFS= read -r -t 4 response <&3 || exit 1
case "$response" in data:*) hex=${response#data:};; *) exit 1;; esac
test "${#hex}" -le 524288 || exit 1
case "$hex" in *[!0-9a-f]*) exit 1;; esac
test "$((${#hex} % 2))" = 0 || exit 1
tmp=$($bb mktemp /tmp/ozma-share-refresh.XXXXXX)
trap '$bb rm -f "$tmp"' EXIT HUP INT TERM
if $bb xxd -r -p <<EOF >"$tmp"
$hex
EOF
then
    test -f "$tmp" && test ! -L "$tmp" || exit 1
    test "$($bb stat -c %s "$tmp")" = "$((${#hex} / 2))" || exit 1
    $bb cat "$tmp" >"$file"
    echo "received:$id" >&3
    read -r -t 4 result <&3
    test "$result" = committed
else
    exit 1
fi
'''


def valid_path(name):
    parts = name.removesuffix('/').split('/')
    return len(name) <= 120 and len(parts) <= 8 and all(
        re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,63}', part) for part in parts)


def validate_tree(files, quota=65536):
    if not 16384 <= quota <= 262144 or quota % 1024:
        raise ValueError('invalid document quota')
    if len(files) > 32 or sum(map(len, files.values())) > quota:
        raise ValueError('document quota exceeded')
    for name, data in files.items():
        path = name.removesuffix('/')
        parent = path[:path.rfind('/') + 1]
        if (not valid_path(name) or (parent and parent not in files)
                or (name.endswith('/') and (data or path in files))):
            raise ValueError('invalid document tree')


def apply_delta(line, sequence, documents, settings, quota=65536):
    if not line.endswith(b'\n'):
        raise ValueError('incomplete mutation')
    fields = line[:-1].decode('ascii').split(':', 5)
    if len(fields) < 3 or fields[0] != str(sequence):
        raise ValueError('unexpected mutation sequence')
    _, op, name, *args = fields
    files = documents.copy()
    if not valid_path(name) and not (name == '@' and op == 'patch'):
        raise ValueError('invalid mutation target')
    if op == 'create' and not args and name not in files:
        files[name] = b''
    elif op == 'delete' and not args and name in files:
        del files[name]
    elif op == 'rename' and len(args) == 1 and valid_path(args[0]) and name in files:
        target = args[0]
        if name.endswith('/') != target.endswith('/'):
            raise ValueError('invalid rename type')
        if name.endswith('/'):
            if target.startswith(name) or any(k.startswith(target) and k != target for k in files):
                raise ValueError('invalid directory move')
            for path in list(files):
                if path.startswith(name):
                    files[target + path[len(name):]] = files.pop(path)
        else:
            files[target] = files.pop(name)
    elif op == 'patch' and len(args) == 3 and not name.endswith('/') and (name == '@' or name in files):
        length, offset, data = args
        if not all(re.fullmatch('[0-9]{1,6}', n) for n in (length, offset)):
            raise ValueError('invalid patch range')
        length, offset = int(length), int(offset)
        if (length > (4096 if name == '@' else quota) or offset + len(data) // 2 > length
                or len(data) % 2 or not re.fullmatch('[0-9a-f]*', data)):
            raise ValueError('invalid patch data')
        base = settings if name == '@' else files[name]
        value = bytearray(base[:length].ljust(length, b'\0'))
        value[offset:offset + len(data) // 2] = bytes.fromhex(data)
        if name == '@':
            settings = bytes(value)
        else:
            files[name] = bytes(value)
    else:
        raise ValueError('invalid mutation')
    validate_tree(files, quota)
    return files, settings


def apply_metadata(line, sequence, documents, settings, metadata, quota=65536):
    attrs = metadata.copy()
    value = None
    if line.startswith(b'!'):
        header, _, line = line[1:].partition(b' ')
        if not re.fullmatch(rb'[0-7]00:[0-9]{1,19}', header) or int(header[4:]) > 2**63 - 1:
            raise ValueError('invalid document metadata')
        value = header.decode('ascii')
    if not line.endswith(b'\n'):
        raise ValueError('incomplete mutation')
    parts = line[:-1].decode('ascii').split(':', 3)
    if len(parts) < 3:
        raise ValueError('invalid mutation')
    seq, op, name = parts[:3]
    if op == 'attr':
        if seq != str(sequence) or len(parts) != 3 or name not in documents or not value:
            raise ValueError('invalid attribute target')
        files = documents
    else:
        files, settings = apply_delta(line, sequence, documents, settings, quota)
    if value:
        if op not in ('create', 'patch', 'attr') or name not in files:
            raise ValueError('unexpected attributes')
        attrs[name] = value
    elif op == 'rename':
        target = parts[3]
        attrs.pop(target, None)
        for key in list(attrs):
            if key == name or (name.endswith('/') and key.startswith(name)):
                attrs[target + key[len(name):]] = attrs.pop(key)
    elif op == 'delete':
        attrs.pop(name, None)
    return files, settings, attrs


def serve_saves(conn, checkpoint, live_mount=False, documents=None, settings=b'', metadata=None, quota=65536):
    with conn.makefile('rb') as stream:
        sequence = 1
        while True:
            if live_mount:
                line = stream.readline(2 * quota + 224)
                if not line:
                    return
                files, value, attrs = apply_metadata(line, sequence, documents or {}, settings, metadata or {}, quota)
                snapshot = ''.join(f'{k}:{files[k].hex()}' + (':' + attrs[k] if k in attrs else '')
                                   + '\n' for k in sorted(files)).encode('ascii')
                checkpoint(snapshot, value)
                documents, settings, metadata = files, value, attrs
                sequence += 1
                conn.sendall(b'committed\n')
                continue
            start = stream.readline(6)
            if not start:
                return
            if start != b'save\n':
                raise ValueError('invalid save request')
            limit = 16384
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
                if name in rows or len(rows) >= 8 or len(data) % 2 or size > limit * 2:
                    raise ValueError('invalid document set')
                rows[name] = line
            snapshot = b''.join(rows[k] for k in sorted(rows))
            checkpoint(snapshot)
            conn.sendall(b'committed\n')


@contextmanager
def save_channel(tmp, checkpoint, live_mount=False, documents=None, settings=None, metadata=None, quota=65536):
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
                        serve_saves(conn, checkpoint, live_mount, documents, settings, metadata, quota)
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


@contextmanager
def share_channel(tmp, writable, shared_commit, shared_refresh=None):
    if not writable:
        yield
        return
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(Path(tmp) / 'share.sock'))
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
                        with conn.makefile('rb') as stream:
                            while line := stream.readline(524323):
                                refresh = re.fullmatch(rb'refresh:([0-9a-f]{32})\n', line)
                                if refresh:
                                    grant_id = refresh.group(1).decode()
                                    if grant_id not in writable or not callable(shared_refresh):
                                        raise ValueError('invalid shared refresh')
                                    try:
                                        data, accept = shared_refresh(grant_id)
                                    except (ValueError, RuntimeError):
                                        conn.sendall(b'rejected\n')
                                        continue
                                    if not isinstance(data, bytes) or len(data) > 262144:
                                        raise ValueError('invalid shared refresh data')
                                    conn.sendall(b'data:' + data.hex().encode('ascii') + b'\n')
                                    if stream.readline(43) != b'received:' + refresh.group(1) + b'\n':
                                        raise ValueError('incomplete shared refresh')
                                    accept()
                                    conn.sendall(b'committed\n')
                                    continue
                                match = re.fullmatch(rb'([0-9a-f]{32}):([0-9a-f]*)\n', line)
                                if not match or match.group(1).decode() not in writable or len(match.group(2)) % 2:
                                    raise ValueError('invalid shared save')
                                try:
                                    shared_commit(match.group(1).decode(), bytes.fromhex(match.group(2).decode()))
                                except (ValueError, RuntimeError):
                                    conn.sendall(b'rejected\n')
                                    continue
                                conn.sendall(b'committed\n')
                    except (OSError, ValueError, RuntimeError, sqlite3.Error, subprocess.SubprocessError):
                        try:
                            conn.sendall(b'rejected\n')
                        except OSError:
                            pass
                return

        worker = threading.Thread(target=broker, name='appimage-shared')
        worker.start()
        try:
            yield
        finally:
            done.set()
            worker.join()


@contextmanager
def stop_channel(tmp, requested, ready_notify=None, heartbeat_notify=None):
    if requested is None and ready_notify is None and heartbeat_notify is None:
        yield
        return
    done = threading.Event()
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(Path(tmp) / 'stop.sock'))
        listener.listen(1)
        listener.settimeout(0.1)

        def broker():
            while not done.is_set():
                try:
                    conn, _ = listener.accept()
                except TimeoutError:
                    continue
                with conn:
                    conn.settimeout(0.1)
                    # Read bounded, newline-terminated control messages.
                    ready = b''
                    notified = False
                    app_ready = False
                    while not done.is_set():
                        try:
                            data = conn.recv(1)
                        except TimeoutError:
                            if app_ready and requested is not None:
                                requested()  # Evaluate health even before the cooperative wait.
                            continue
                        except OSError:
                            return
                        if not data:
                            return
                        ready += data
                        if len(ready) > 11:
                            return
                        if ready.endswith(b'\n'):
                            if ready == b'app-ready\n' and (ready_notify is not None or heartbeat_notify is not None):
                                try:
                                    if not notified:
                                        if ready_notify is not None:
                                            ready_notify()
                                        notified = True
                                    app_ready = True
                                    conn.sendall(b'accepted\n')
                                except (RuntimeError, ValueError, sqlite3.Error, OSError):
                                    return
                                ready = b''
                                continue
                            if ready == b'heartbeat\n' and app_ready and heartbeat_notify is not None:
                                try:
                                    heartbeat_notify()
                                    conn.sendall(b'accepted\n')
                                except (RuntimeError, ValueError, sqlite3.Error, OSError):
                                    return
                                ready = b''
                                continue
                            if ready == b'ready\n':
                                break
                            return
                        if not any(message.startswith(ready) for message in
                                   (b'app-ready\n', b'ready\n', b'heartbeat\n')):
                            return
                    while requested is not None and not done.wait(0.1):
                        if requested():
                            try:
                                conn.sendall(b'stop\n')
                            except OSError:
                                return
                            done.wait()
                            return
                continue

        worker = threading.Thread(target=broker, name='appimage-stop')
        worker.start()
        try:
            yield
        finally:
            done.set()
            worker.join()


APP_READY = '''#!/bin/sh
set -eu
exec 3<>/dev/ttyS3
printf 'app-ready\\n' >&3
IFS= read -r -t 3 response <&3
test "$response" = accepted
'''


WAIT_STOP = '''#!/bin/sh
set -eu
exec 3<>/dev/ttyS3
echo ready >&3
IFS= read -r command <&3
test "$command" = stop
'''


HEARTBEAT = '''#!/bin/sh
set -eu
exec 3<>/dev/ttyS3
printf 'heartbeat\\n' >&3
IFS= read -r -t 3 response <&3
test "$response" = accepted
'''


INIT = '''#!/bin/sh
set -eu
bb=/bin/busybox
$bb mount -t proc proc /proc
$bb mount -t devtmpfs devtmpfs /dev
$bb chmod 600 /dev/ttyS0 /dev/console
if test -x /bin/ozma-save || test -x /bin/appimage-fuse || test -x /bin/ozma-share-save; then
    $bb stty -F /dev/ttyS1 raw -echo 115200
    $bb chmod 600 /dev/ttyS1
    if test -x /bin/ozma-save; then $bb chown 65534:65534 /dev/ttyS1; fi
fi
if test -x /bin/ozma-frame; then
    if test -f /virtio-display; then
        count=0
        until test -c /dev/vport0p1; do
            count=$((count+1))
            if test "$count" -gt 100; then echo 'ozma-guest: missing virtio port'; $bb poweroff -f; exit 1; fi
            $bb usleep 20000
        done
        $bb ln -s /dev/vport0p1 /dev/ozdisplay
    else
        $bb stty -F /dev/ttyS4 raw -echo 115200 min 0 time 40
        $bb ln -s /dev/ttyS4 /dev/ozdisplay
    fi
    $bb chmod 600 /dev/ozdisplay
    $bb chown 65534:65534 /dev/ozdisplay
fi
if test -x /bin/ozma-stream-record; then
    count=0
    until test -c /dev/vport0p5; do
        count=$((count+1))
        if test "$count" -gt 100; then echo 'ozma-guest: missing microphone port'; $bb poweroff -f; exit 1; fi
        $bb usleep 20000
    done
    $bb ln -s /dev/vport0p5 /dev/ozinput
    $bb chmod 600 /dev/ozinput
    $bb chown 65534:65534 /dev/ozinput
fi
if test -x /bin/ozma-stream-play; then
    count=0
    until test -c /dev/vport0p4; do
        count=$((count+1))
        if test "$count" -gt 100; then echo 'ozma-guest: missing stream port'; $bb poweroff -f; exit 1; fi
        $bb usleep 20000
    done
    $bb ln -s /dev/vport0p4 /dev/ozstream
    $bb chmod 600 /dev/ozstream
    $bb chown 65534:65534 /dev/ozstream
fi
if test -x /bin/ozma-play; then
    count=0
    until test -c /dev/vport0p3; do
        count=$((count+1))
        if test "$count" -gt 100; then echo 'ozma-guest: missing speaker port'; $bb poweroff -f; exit 1; fi
        $bb usleep 20000
    done
    $bb ln -s /dev/vport0p3 /dev/ozspeaker
    $bb chmod 600 /dev/ozspeaker
    $bb chown 65534:65534 /dev/ozspeaker
fi
if test -f /virtio-clipboard; then
    count=0
    until test -c /dev/vport0p2; do
        count=$((count+1))
        if test "$count" -gt 100; then echo 'ozma-guest: missing clipboard port'; $bb poweroff -f; exit 1; fi
        $bb usleep 20000
    done
    $bb ln -s /dev/vport0p2 /dev/ozclipboard
    $bb chmod 600 /dev/ozclipboard
    $bb chown 65534:65534 /dev/ozclipboard
fi
if test -x /bin/ozma-share-save; then
    $bb stty -F /dev/ttyS2 raw -echo 115200 min 0 time 40
    $bb chmod 600 /dev/ttyS2
    $bb chown 65534:65534 /dev/ttyS2
fi
if test -x /bin/ozma-wait-stop; then
    $bb stty -F /dev/ttyS3 raw -echo 115200
    $bb chmod 600 /dev/ttyS3
    $bb chown 65534:65534 /dev/ttyS3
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
if test -x /bin/ozma-wayland; then
    $bb mkdir -m 700 /tmp/wayland
    $bb chown 65534:65534 /tmp/wayland
    $bb su -s /bin/sh -c 'exec /bin/busybox setpriv --nnp /bin/busybox env -i OZMA_OUTPUT=GUEST_OUTPUT XDG_RUNTIME_DIR=/tmp/wayland /bin/ozma-wayland' nobody </dev/null >/dev/null 2>&1 &
    count=0
    until test -S /tmp/wayland/wayland-0; do
        count=$((count+1))
        if test "$count" -gt 100; then echo 'ozma-guest: compositor failed'; $bb poweroff -f; exit 1; fi
        $bb usleep 20000
    done
fi
if test -x /bin/ozma-share-save; then
    while read -r grant; do
        $bb chown 65534:65534 "/Shared/$grant"
    done < /writable-grants
fi
echo 'ozma-guest: starting'
status=0
$bb timeout -s KILL GUEST_TIMEOUT $bb su -s /bin/sh -c '
    cd /tmp/home || exit 125
    if test -x /bin/ozma-wayland; then
        exec /bin/busybox setpriv --nnp /bin/busybox env -i PATH=/bin HOME=/tmp/home TMPDIR=/tmp XDG_RUNTIME_DIR=/tmp/wayland WAYLAND_DISPLAY=wayland-0 XDG_SESSION_TYPE=wayland GDK_BACKEND=wayland GSK_RENDERER=cairo QT_QUICK_BACKEND=software QT_OPENGL=software GSETTINGS_BACKEND=memory NO_AT_BRIDGE=1 QT_QPA_PLATFORM=wayland QT_WAYLAND_DISABLE_WINDOWDECORATION=1 QT_PLUGIN_PATH=/usr/lib/x86_64-linux-gnu/qt5/plugins:/usr/lib/x86_64-linux-gnu/qt6/plugins /image --appimage-extract-and-run
    fi
    exec /bin/busybox setpriv --nnp /bin/busybox env -i PATH=/bin HOME=/tmp/home TMPDIR=/tmp /image --appimage-extract-and-run
' nobody </dev/null >/dev/null 2>&1 || status=$?
if test "$status" = 0 && test -x /bin/ozma-backup; then
    $bb timeout -s KILL 8 $bb su -s /bin/sh -c '
        cd /tmp/home/Documents || exit 125
        exec /bin/busybox setpriv --nnp /bin/busybox env -i PATH=/bin TMPDIR=/tmp /bin/ozma-backup
    ' nobody </dev/null >/dev/null 2>&1 || { echo 'ozma-guest: backup failed'; status=124; }
fi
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


def staging_parent():
    if os.environ.get('OZMA_GUEST_TMPFS', '0') == '0':
        return None
    if os.environ['OZMA_GUEST_TMPFS'] != '1':
        raise ValueError('OZMA_GUEST_TMPFS must be 0 or 1')
    parent = Path('/dev/shm')
    mounts = [line.split(' - ', 1)[1].split()[0] for line in Path('/proc/self/mountinfo').read_text().splitlines()
              if line.split()[4] == str(parent)]
    if parent.resolve() != parent or mounts != ['tmpfs'] or os.statvfs(parent).f_flag & os.ST_NOEXEC:
        raise RuntimeError('requires executable tmpfs at /dev/shm')
    return parent


def runtime_pins():
    """Select a local pack or a delegated SDK cache object. Never fall back on failed refresh."""
    def values(keys):
        return [os.getenv('OZMA_RUNTIME_' + key) for key in keys]
    pins = values(('PACK', 'HEAD', 'KEY', 'VERSION', 'PROFILE'))
    distribution = values(('UPDATER', 'REPO', 'ROOT', 'STATE'))
    if any(v is not None for v in distribution):
        if not all(distribution) or not all(pins[1:]) or pins[0] is not None:
            raise ValueError('provide one complete runtime distribution and independent pins')
        updater, repo, anchor, state = map(Path, distribution)
        if not all(path.is_absolute() for path in (updater, repo, anchor, state)):
            raise ValueError('runtime distribution requires absolute paths')
        receipt = json.loads(subprocess.check_output([updater, 'runtime', repo, anchor, state, pins[3],
                                                     '--profile', pins[4], '--arch', 'x86_64'],
                                                    timeout=180, stdin=subprocess.DEVNULL))
        digest = receipt['sha256']
        path = Path(receipt['path'])
        if (receipt['version'] != pins[3] or not re.fullmatch('[0-9a-f]{64}', digest)
                or path != state/'runtime-cache'/digest or path.is_symlink() or not path.is_file()
                or path.stat().st_size != receipt['length']):
            raise ValueError('unapproved runtime cache selection')
        pins[0] = path
    return pins

def stage_portal(root, name):
    from wayland_profiles import _copy, _closure
    portal = root/'bin/ozma-portal'
    flags = subprocess.check_output(['pkg-config','--cflags','--libs','gio-2.0'],text=True).split()
    subprocess.run(['cc','-O2',Path(__file__).resolve().parents[1]/'sdk/guest-portal.c','-o',portal,*flags],check=True)
    daemon = Path('/usr/bin/dbus-daemon')
    _copy(daemon,root)
    for path in set(_closure(portal)+_closure(daemon)):
        if not (root/path.relative_to('/')).exists():
            _copy(path,root)
    (root/'etc/machine-id').write_text(os.urandom(16).hex()+'\n')
    (root/'bus.conf').write_text('''<busconfig><type>session</type><listen>unix:path=/tmp/wayland/bus</listen>
<auth>EXTERNAL</auth><policy context="default"><allow own="*"/><allow send_destination="*"/>
<allow receive_sender="*"/></policy></busconfig>''')
    wrapper = root/'bin/portal-launch'
    wrapper.write_text('''#!/bin/sh
set -eu
export DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/wayland/bus
/usr/bin/dbus-daemon --config-file=/bus.conf --fork
OZMA_PORTAL_DOCUMENT='''+name+''' /bin/ozma-portal >/tmp/wayland/ready &
i=0
until /bin/busybox grep -q '^ready$' /tmp/wayland/ready; do
    i=$((i+1)); test "$i" -lt 100; /bin/busybox usleep 30000
done
exec /image "$@"
''')
    wrapper.chmod(0o755)

def stage_foreign(root, pack_path, generation, ecosystem, command, base=None, extensions=(), *, graphical=False):
    from ozma_sdk.ozmapack_guest import stage
    projection = root.parent / 'projection'
    guard = Path(__file__).resolve().parents[1] / 'target/foreign-guard'
    if graphical:
        guard = guard.with_name('foreign-guard-wayland')
    if not guard.is_file() or guard.is_symlink():
        raise RuntimeError('build target/foreign-guard first')
    shutil.copyfile(guard, root / 'bin/foreign-guard')
    (root / 'bin/foreign-guard').chmod(0o755)
    if base is not None:
        if ecosystem != 'snap' or extensions:
            raise ValueError('base applies only to Snap')
        from ozma_sdk.ozmapack_snap_base import stage_extended
        env = {}
        argv = stage_extended(pack_path, generation, projection, command, base=base,environment=env)
        (projection / 'base/base.snap').rename(projection / 'base.snap')
        (projection / 'base').rmdir()
    else:
        argv = [stage(pack_path, generation, projection, ecosystem, command, extensions=extensions)]
    for item in projection.iterdir():
        item.rename(root / item.name)
    for subtree in ('app','usr'):
        directory = root / subtree
        if directory.is_dir():
            directory.chmod(0o755)
            for child in directory.rglob('*'):
                if child.is_dir():
                    child.chmod(0o755)
    script = '#!/bin/sh\nset -eu\n'
    if ecosystem == 'snap':
        # Resolve only the system extractor's dependencies. The host never opens the SquashFS.
        builder = runpy.run_path(str(Path(__file__).with_name('wayland_profiles.py')))
        extractor = Path('/usr/bin/unsquashfs')
        for dependency in builder['_closure'](extractor):
            builder['_copy'](dependency, root)
        shutil.copyfile(extractor, root / 'bin/unsquashfs')
        (root / 'bin/unsquashfs').chmod(0o755)
        if base and base['expected_name'] == 'core20' and argv[:-1] == ['/tmp/snap/snap/command-chain/snapcraft-runner']:
            # Only the library subset needed by the qualified x86-64 CLI.
            script += ('/bin/unsquashfs -strict-errors -processors 1 -no-xattrs -dest /tmp/base /base.snap '
                       'usr/lib/x86_64-linux-gnu/ld-2.31.so usr/lib/x86_64-linux-gnu/libc-2.31.so '
                       'usr/lib/x86_64-linux-gnu/libc.so.6\n'
                       'export SNAP_BASE=/tmp/base SNAP_LIBRARY_PATH=/tmp/base/usr/lib/x86_64-linux-gnu\n')
            argv.insert(-1, '/tmp/base/usr/lib/x86_64-linux-gnu/ld-2.31.so')
        elif base and base['expected_name']=='core22' and argv==['/tmp/snap/bin/locales-launch','/tmp/snap/bin/tree-launch','/tmp/snap/bin/tree']:
            lib = '/tmp/base/usr/lib/x86_64-linux-gnu'
            loader = lib+'/ld-linux-x86-64.so.2'
            bash = [loader,'/tmp/base/usr/bin/bash']
            argv = bash + [argv[0]] + bash + [argv[1],loader,argv[2]]
            for name in ('mkdir','touch','date'):
                (root/'bin'/name).symlink_to('busybox')
            script += ('/bin/unsquashfs -strict-errors -processors 1 -no-xattrs -dest /tmp/base /base.snap '
                       'usr/bin/bash usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 '
                       'usr/lib/x86_64-linux-gnu/libc.so.6 usr/lib/x86_64-linux-gnu/libtinfo.so.6*\n'
                       f'export SNAP_BASE=/tmp/base SNAP_USER_COMMON=/tmp/home LANG=C LD_LIBRARY_PATH={lib}\n')
        elif (root / 'base.snap').exists():
            script += ('/bin/unsquashfs -strict-errors -processors 1 -no-xattrs -dest /tmp/base /base.snap\n'
                       'export SNAP_BASE=/tmp/base LD_LIBRARY_PATH=/tmp/base/usr/lib/x86_64-linux-gnu:/tmp/base/lib/x86_64-linux-gnu\n')
        script += ('LD_LIBRARY_PATH= /bin/unsquashfs -strict-errors -processors 1 -no-xattrs -dest /tmp/snap /image.snap\n'
                   'export SNAP=/tmp/snap SNAP_USER_DATA=/tmp/home PATH=/tmp/snap/bin:/bin\n')
        if base:
            import shlex
            script += ''.join('export '+shlex.quote(k+'='+v)+'\n' for k,v in sorted(env.items()))
            if base['expected_name']=='core22':
                script += 'export PATH=/tmp/snap/usr/sbin:/tmp/snap/usr/bin:/tmp/snap/sbin:/tmp/snap/bin:/bin\n'
    else:
        script += 'export PATH=/app/bin:/usr/bin:/bin LD_LIBRARY_PATH=/app/lib:/usr/lib\n'
    # SDK validates every path component; quote independently at this shell boundary.
    import shlex
    (root / 'image').write_text(script + 'exec ' + shlex.join(argv) + '\n')


def run(pack_path, generation, sha256, kernel, busybox, *, installation=None, reserve=None, settings=None, documents=None, checkpoint=None, live_mount=False, metadata=None, backup_source=None, quota=65536, shared=None, writable=None, shared_commit=None, shared_refresh=None, memory_mib=512, vcpus=1, guest_group=None, stop_requested=None, ready_notify=None, heartbeat_notify=None, display_dir=None, wayland=False, paste_file=None, copy_to=None, session_seconds=None, wayland_clipboard=False, microphone=None, speaker=None, foreign=None, stream_input=False, stream_output=False, revoke_path=None, trusted_virgl=None, portal_document=None, isolated_virgl=False, sqlite_migration=None):
    if foreign is not None and (any(v is not None for v in (installation, reserve, settings, documents, shared,
            paste_file, copy_to, microphone, speaker, checkpoint, guest_group)) or live_mount or stream_input or stream_output
            or (display_dir is not None and (not wayland or foreign[0] != 'flatpak'))):
        raise ValueError('foreign development guests require an isolated grant-free launch')
    if portal_document is not None and (not installation or not wayland or foreign or
            not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,63}',portal_document) or portal_document not in (documents or {})):
        raise ValueError('portal requires an existing private document')
    if sqlite_migration is not None:
        version, database, table, before, after, base_version, direction = sqlite_migration
        if (not installation or not reserve or settings is None or live_mount or foreign or wayland
                or display_dir or shared or backup_source or stream_input or stream_output or microphone or speaker
                or paste_file or copy_to or type(version) is not int or version<1
                or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,63}',database)
                or database not in (documents or {}) or any(database+s in documents for s in ('-wal','-shm','-journal'))
                or any(not re.fullmatch('[A-Za-z_][A-Za-z0-9_]{0,63}',field) for field in (table,before,after))
                or type(base_version) is not int or not 0<=base_version<2147483647 or direction not in ('up','down')):
            raise ValueError('requires an offline private SQLite document and bounded rename')
    if isolated_virgl and not trusted_virgl:
        raise ValueError('isolated renderer requires an explicit GPU grant')
    if trusted_virgl is not None and (foreign or not installation or not wayland or memory_mib != 1024
                                      or os.getenv('OZMA_DISPLAY_TRANSPORT') != 'virtio' or not session_seconds):
        raise ValueError('trusted virgl requires installed Wayland, virtio display, 1024 MiB and extended session')
    if session_seconds is not None and (type(session_seconds) is not int or not 25 <= session_seconds <= 3660 or not installation or not wayland):
        raise ValueError('extended sessions require a Wayland installation and 25..3660 seconds')
    if wayland_clipboard and (not wayland or (paste_file is None and copy_to is None)):
        raise ValueError('native clipboard requires Wayland and an explicit transfer grant')
    if wayland and display_dir is None:
        raise ValueError('--wayland requires --display-dir')
    if type(memory_mib) is not int or memory_mib not in (512, 768, 1024):
        raise ValueError('memory_mib must be 512, 768, or 1024')
    if type(vcpus) is not int or vcpus not in (1, 2):
        raise ValueError('vcpus must be 1 or 2')
    custom_profile = memory_mib != 512 or vcpus != 1
    if custom_profile and (checkpoint is None or settings is None or reserve is None or not installation):
        raise ValueError('custom guest profiles require catalog state')
    if os.geteuid() == 0:
        raise PermissionError('run QEMU as an unprivileged user')
    if shared is not None:
        if not live_mount:
            raise ValueError('shared grants require --live-mount')
        if (not isinstance(shared, dict) or len(shared) > 8 or not all(isinstance(v, bytes) for v in shared.values())
                or sum(len(data) for data in shared.values()) > 262144):
            raise ValueError('invalid shared grant set')
        if any(not isinstance(grant_id, str) or not re.fullmatch('[0-9a-f]{32}', grant_id)
               or not isinstance(data, bytes) for grant_id, data in shared.items()):
            raise ValueError('invalid shared grant')
    if writable is not None and (not isinstance(writable, set) or shared is None or not writable <= shared.keys()
                                 or any(not isinstance(g, str) or not re.fullmatch('[0-9a-f]{32}', g) for g in writable)
                                  or (writable and (not callable(shared_commit) or not callable(shared_refresh)))):
        raise ValueError('invalid writable shared grants')
    with tempfile.TemporaryDirectory(dir=staging_parent()) as tmp:
        root = Path(tmp) / 'guest'
        for name in ('bin', 'dev', 'etc', 'proc', 'tmp'):
            (root / name).mkdir(parents=True, mode=0o755)
            (root / name).chmod(0o755)
        if sqlite_migration is not None:
            helper = Path(__file__).resolve().parents[1]/'target/release/sqlite-migrate'
            shutil.copyfile(helper,root/'bin/sqlite-migrate')
            (root/'bin/sqlite-migrate').chmod(0o755)
            # No application code or SQL text is staged for this maintenance boot.
            (root/'image').write_text(f'#!/bin/sh\nexec /bin/sqlite-migrate /tmp/home/Documents/{database} {table} {before} {after} {base_version} {direction}\n')
        elif foreign is not None:
            stage_foreign(root, pack_path, generation, *foreign, graphical=wayland)
        else:
            with Package.open(pack_path) as pack:
                stage_guest_image(pack, root / 'image', generation=generation, sha256=sha256,
                                  architecture='x86_64', max_bytes=64 * 1024 * 1024)
        shutil.copyfile(busybox, root / 'bin/busybox')
        (root / 'bin/busybox').chmod(0o755)
        (root / 'bin/sh').symlink_to('busybox')
        (root / 'etc/passwd').write_text('root:x:0:0:root:/:/bin/sh\nnobody:x:65534:65534:nobody:/tmp/home:/bin/sh\n')
        (root / 'etc/group').write_text('root:x:0:\nnogroup:x:65534:\n')
        mode = os.getenv('OZMA_OUTPUT', '640x400')
        if mode not in ('320x200', '640x400', '800x600'):
            raise ValueError('unsupported output mode')
        if session_seconds:
            (Path(tmp) / 'session.seconds').write_text(str(session_seconds))
        timeout = session_seconds or (24 if wayland or (root / 'base.snap').exists() else 8)
        init = INIT.replace('GUEST_OUTPUT', mode).replace('GUEST_TIMEOUT', str(timeout))
        if foreign is not None:
            init = init.replace('/image --appimage-extract-and-run', '/bin/foreign-guard')
        (root / 'init').write_text(init)
        if wayland:
            runtime = Path(__file__).resolve().parents[1] / 'target/wayland-runtime'
            pins = runtime_pins()
            if any(p is not None for p in pins):
                if not all(pins):
                    raise ValueError('signed runtime requires pack, head, key, version and profile')
                from ozma_sdk.ozmapack_runtime import stage
                bundle, head, key, version, profile = pins
                with Package.open(bundle) as signed:
                    signed.verify(expected=head)
                    runtime = stage(signed, Path(tmp) / 'signed-runtime', public_key=Path(key).read_bytes(),
                                    version=version, profile=profile, arch='x86_64', at=head)
            if not (runtime / 'bin/ozma-wayland').is_file():
                raise RuntimeError('run scripts/build-wayland-guest.py first')
            for item in runtime.rglob('*'):
                dest = root / item.relative_to(runtime)
                if item.is_symlink() or not (item.is_dir() or item.is_file()):
                    raise ValueError('unexpected runtime entry')
                if item.is_dir():
                    dest.mkdir(exist_ok=True)
                    dest.chmod(0o755)
                else:
                    with dest.open('xb') as out, item.open('rb') as src:
                        shutil.copyfileobj(src, out)
                    dest.chmod(0o755 if item.stat().st_mode & 0o111 else 0o644)
        if display_dir is not None:
            if os.getenv('OZMA_DISPLAY_TRANSPORT', 'pci') not in ('pci', 'virtio'):
                raise ValueError('invalid display transport')
            if os.getenv('OZMA_DISPLAY_TRANSPORT') == 'virtio':
                (root / 'virtio-display').touch()
                (Path(tmp) / 'display.virtio').touch()
            for helper in ('frame', 'input'):
                path = root / ('bin/ozma-' + helper)
                path.write_text(graphics[helper.upper()])
                path.chmod(0o755)
        if stop_requested is not None:
            (root / 'bin/ozma-wait-stop').write_text(WAIT_STOP)
            (root / 'bin/ozma-wait-stop').chmod(0o755)
        audio = runpy.run_path(str(Path(__file__).with_name('appimage_audio.py')))
        for helper, enabled in [('play', stream_output), ('record', stream_input)]:
            if enabled:
                path = root / ('bin/ozma-stream-' + helper)
                path.write_text(audio['STREAM_' + helper.upper()])
                path.chmod(0o755)
        if microphone is not None or speaker is not None:
            staged = audio['stage'](Path(tmp), microphone, speaker)
            if microphone is not None:
                staged['microphone'].rename(root / 'microphone.wav')
                (root / 'microphone.wav').chmod(0o444)
            for helper, grant in [('play', speaker), ('record', microphone)]:
                if grant is not None:
                    path = root / ('bin/ozma-' + helper)
                    path.write_text(audio[helper.upper()])
                    path.chmod(0o755)
        channel = runpy.run_path(str(Path(__file__).with_name('appimage_clipboard.py')))
        paste = None
        if paste_file is not None:
            with os.fdopen(os.open(paste_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise ValueError('expected regular paste file')
                paste = stream.read(4097).decode('utf-8')
        if paste_file is not None or copy_to is not None:
            (root / 'bin/ozma-copy').write_text(channel['COPY'])
            (root / 'bin/ozma-copy').chmod(0o755)
            (root / 'bin/ozma-paste').write_text(channel['PASTE'])
            (root / 'bin/ozma-paste').chmod(0o755)
            (root / 'virtio-clipboard').touch()
            if wayland_clipboard:
                if paste_file is not None:
                    (root / 'native-paste').touch()
                if copy_to is not None:
                    (root / 'native-copy').touch()
        if ready_notify is not None or heartbeat_notify is not None:
            (root / 'bin/ozma-ready').write_text(APP_READY)
            (root / 'bin/ozma-ready').chmod(0o755)
        if heartbeat_notify is not None:
            (root / 'bin/ozma-heartbeat').write_text(HEARTBEAT)
            (root / 'bin/ozma-heartbeat').chmod(0o755)
        if live_mount:
            if checkpoint is None or settings is None:
                raise ValueError('live mount requires catalog')
            shared_dir = root / 'Shared'
            shared_dir.mkdir(mode=0o700)
            for grant_id, data in (shared or {}).items():
                (shared_dir / grant_id).write_bytes(data)
                (shared_dir / grant_id).chmod(0o600 if writable and grant_id in writable else 0o444)
            shared_dir.chmod(0o555)
            helper = Path(__file__).resolve().parents[1] / 'sdk/appimage-fuse/target/x86_64-unknown-linux-musl/release/appimage-fuse'
            shutil.copyfile(helper, root / 'bin/appimage-fuse')
            (root / 'bin/appimage-fuse').chmod(0o755)
            (root / 'metadata').write_text(''.join(f'{k}:{v}\n' for k, v in (metadata or {}).items()))
            (root / 'metadata').chmod(0o600)
            (root / 'quota').write_text(str(quota))
            (root / 'quota').chmod(0o600)
            if backup_source:
                backup = Path(__file__).resolve().parents[1] / 'target/release/ozma-backup'
                shutil.copyfile(backup, root / 'bin/ozma-backup')
                (root / 'bin/ozma-backup').chmod(0o755)
                (root / 'backup-source').write_text(backup_source)
                (root / 'backup-source').chmod(0o444)
            if writable:
                (root / 'writable-grants').write_text(''.join(g + '\n' for g in sorted(writable)))
                (root / 'writable-grants').chmod(0o600)
                (root / 'bin/ozma-share-save').write_text(SHARE_SAVE)
                (root / 'bin/ozma-share-save').chmod(0o755)
                (root / 'bin/ozma-share-refresh').write_text(SHARE_REFRESH)
                (root / 'bin/ozma-share-refresh').chmod(0o755)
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
            validate_tree(documents or {}, quota)
            for name, data in sorted((documents or {}).items()):
                if '/' in name and not live_mount:
                    raise ValueError('document tree requires --live-mount')
                if name.endswith('/'):
                    (directory / name).mkdir(mode=0o700)
                else:
                    (directory / name).write_bytes(data)
        if portal_document is not None:
            stage_portal(root,portal_document)
            init = init.replace('/image --appimage-extract-and-run','/bin/portal-launch --appimage-extract-and-run')
            (root/'init').write_text(init)
        if trusted_virgl is not None:
            from virtio_gpu_probe import probe, stage_gpu
            node, modules = trusted_virgl
            if not isolated_virgl:
                probe(node)
            setup = stage_gpu(root, Path(kernel), Path(modules))
            # The GPU occupies virtio index zero in this device layout.
            init = init.replace('/dev/vport0p','/dev/vport1p')
            (root/'init').write_text(init.replace('$bb chmod 755 /image',setup+'$bb chmod 755 /image'))
            (Path(tmp)/('isolated-virgl' if isolated_virgl else 'trusted-virgl')).write_text(str(node))
        (root / 'init').chmod(0o755)
        archive = Path(tmp) / 'initrd'
        names = sorted(str(p.relative_to(root)) for p in root.rglob('*'))
        with archive.open('xb') as out:
            subprocess.run(['cpio', '--quiet', '-o', '-H', 'newc', '--owner=0:0'],
                           input=('\n'.join(names) + '\n').encode(), cwd=root, stdout=out, check=True)
        if trusted_virgl:
            packed = archive.with_suffix('.zst')
            subprocess.run(['zstd','-q','-1','-T1',archive,'-o',packed],check=True)
            packed.replace(archive)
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
        if custom_profile:
            command[1:1] = ['--memory-mib', str(memory_mib), '--vcpus', str(vcpus)]
        if installation is not None:
            command.append(installation)
        gpu_context = nullcontext()
        if isolated_virgl:
            from isolated_virgl import renderer
            gpu_context = renderer(tmp,node)
        with (gpu_context as renderer_pid, save_channel(tmp, checkpoint, live_mount, documents, settings, metadata, quota),
              share_channel(tmp, writable, shared_commit, shared_refresh),
              graphics['display_channel'](tmp, display_dir, ready=ready_notify if wayland else None,
                                          close_requested=stop_requested if wayland else None),
              audio['speaker_channel'](tmp, speaker),
              audio['stream_channel'](tmp, stream_input, stream_output, revoke_path=revoke_path),
              channel['clipboard_channel'](tmp, paste, copy_to)):
            if reserve is not None:
                receipt_args, on_stopped = reserve()
                command.extend(receipt_args)
            if live_mount:
                command.append('live-mount')
            if guest_group is not None:
                leaf, inode = guest_group
                if renderer_pid is not None:
                    from appimage_cgroup import verify
                    verify(leaf,inode)
                    (leaf/'cgroup.procs').write_text(str(renderer_pid))
                    if str(renderer_pid) not in (leaf/'cgroup.procs').read_text().split():
                        raise RuntimeError('renderer cgroup assignment failed')
                command[:0] = [sys.executable, '-I', Path(__file__).with_name('appimage_cgroup.py'), leaf, str(inode)]
            with stop_channel(tmp, stop_requested, ready_notify, heartbeat_notify):
                result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, check=True)
        if reserve is not None:
            on_stopped()
        markers = [line for line in result.stdout.splitlines() if line.startswith(b'ozma-guest:')]
        if b'ozma-guest: backup failed' in markers:
            raise RuntimeError('application exited successfully but automatic SQLite backup failed')
        if markers != [b'ozma-guest: starting', b'ozma-guest: exit=0']:
            if len(markers) == 2 and markers[0] == b'ozma-guest: starting':
                match = re.fullmatch(rb'ozma-guest: exit=([1-9][0-9]{0,2})', markers[1])
                if match and int(match[1]) <= 255:
                    raise GuestExit(int(match[1]))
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
