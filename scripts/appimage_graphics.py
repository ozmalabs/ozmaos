"""Small, bounded host/guest graphics channel for AppImage QEMU sessions."""

from contextlib import contextmanager
import os
from pathlib import Path
import re
import socket
import stat
import threading

WIDTH = 320
HEIGHT = 200
RGB_SIZE = WIDTH * HEIGHT * 3
PPM_HEADER = b'P6\n320 200\n255\n'
_KEY = re.compile(rb'key (?:down|up) [A-Za-z0-9_]{1,32}\n\Z')
_MOUSE = re.compile(rb'mouse ([0-9]{1,3}) ([0-9]{1,3}) ([0-7])\n\Z')

# These are installed by the caller at /bin/ozma-frame and /bin/ozma-input.
# QEMU configures ttyS2 as a raw byte stream; host paths are supplied as argv.
FRAME = r'''#!/bin/sh
set -eu
test "$#" = 1
test "$(/bin/busybox wc -c < "$1")" -eq 192000
exec 3<>/dev/ttyS2
printf 'frame\n' >&3
/bin/busybox cat < "$1" >&3
IFS= read -r -t 4 ack <&3
test "$ack" = ok
'''
INPUT = r'''#!/bin/sh
set -eu
exec 3<>/dev/ttyS2
printf 'input\n' >&3
IFS= read -r -t 3 response <&3
printf '%s\n' "$response"
'''


def _read_exact(conn, count):
    chunks = bytearray()
    while len(chunks) < count:
        part = conn.recv(min(65536, count - len(chunks)))
        if not part:
            raise ValueError('truncated frame')
        chunks.extend(part)
    return bytes(chunks)


def _valid_input(data):
    if _KEY.fullmatch(data):
        return True
    match = _MOUSE.fullmatch(data)
    return bool(match and int(match[1]) <= 319 and int(match[2]) <= 199)


@contextmanager
def display_channel(tmp, directory):
    """Serve frame/input requests over tmp/share.sock; input datagrams arrive in directory."""
    if directory is None:
        yield
        return
    directory = Path(directory)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise PermissionError('input directory must be an existing private directory owned by this user')
    tmp = Path(tmp)
    share = tmp / 'share.sock'
    input_path = directory / 'input.sock'
    if share.exists() or share.is_symlink() or input_path.exists() or input_path.is_symlink():
        raise FileExistsError('graphics socket path already exists')

    incoming = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stop = threading.Event()
    owned = []
    try:
        for sock, path in ((incoming, input_path), (listener, share)):
            sock.bind(str(path))
            owned.append((path, path.lstat().st_ino))
            path.chmod(0o600)
        incoming.setblocking(False)
        listener.listen(1)
        listener.settimeout(0.1)

        def serve():
            while not stop.is_set():
                try:
                    conn, _ = listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                with conn:
                    conn.settimeout(0.1)
                    while not stop.is_set():
                        try:
                            first = conn.recv(1)
                        except socket.timeout:
                            continue
                        except OSError:
                            break
                        if not first:
                            break
                        try:
                            conn.settimeout(2)
                            command = first + _read_exact(conn, 5)
                            if command == b'frame\n':
                                rgb = _read_exact(conn, RGB_SIZE)
                                target = directory / 'frame.ppm'
                                if target.is_symlink():
                                    raise ValueError('invalid frame target')
                                temp = directory / ('.frame.' + str(os.getpid()))
                                fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                                try:
                                    with os.fdopen(fd, 'wb') as out:
                                        out.write(PPM_HEADER + rgb)
                                    os.replace(temp, target)
                                finally:
                                    temp.unlink(missing_ok=True)
                                conn.sendall(b'ok\n')
                            elif command == b'input\n':
                                try:
                                    data = incoming.recv(256)
                                except BlockingIOError:
                                    data = b''
                                conn.sendall(data if _valid_input(data) else b'none\n')
                            else:
                                break
                            conn.settimeout(0.1)
                        except (OSError, ValueError):
                            break

        thread = threading.Thread(target=serve, name='appimage-graphics', daemon=True)
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join()
    finally:
        incoming.close()
        listener.close()
        for path, inode in owned:
            try:
                if path.lstat().st_ino == inode:
                    path.unlink()
            except FileNotFoundError:
                pass
