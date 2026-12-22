"""Small, bounded host/guest graphics channel for AppImage QEMU sessions."""

from contextlib import contextmanager
import os
from pathlib import Path
import re
import socket
import stat
import threading
import zlib

WIDTH = 320
HEIGHT = 200
RGB_SIZE = WIDTH * HEIGHT * 3
PPM_HEADER = b'P6\n320 200\n255\n'
_KEY = re.compile(rb'key (?:down|up) [A-Za-z0-9_]{1,32}\n\Z')
_MOUSE = re.compile(rb'mouse ([0-9]{1,3}) ([0-9]{1,3}) ([0-7])\n\Z')

# These are installed by the caller at /bin/ozma-frame and /bin/ozma-input.
# The dedicated PCI UART carries frames and input on ttyS4.
FRAME = r'''#!/bin/sh
set -eu
bb=/bin/busybox
file=$1
shift
case "$#" in
    0) set -- 320 200;;
    2) ;;
    4) ;;
    *) exit 2;;
esac
for n in "$@"; do case "$n" in ''|*[!0-9]*|????*) exit 2;; esac; done
if test "$#" = 2; then
    case "$1:$2" in 320:200|640:400|800:600) ;; *) exit 2;; esac
    header="frame $1 $2"
    size=$(($1 * $2 * 3))
else
    header="rect $1 $2 $3 $4"
    size=$(($3 * $4 * 3))
fi
test "$($bb wc -c < "$file")" -eq "$size"
exec 3<>/dev/ozdisplay
if test "${OZMA_FRAME_GZIP:-0}" = 1; then
    tmp=$($bb mktemp /tmp/frame.XXXXXX)
    trap '$bb rm -f "$tmp"' EXIT
    $bb gzip -c < "$file" > "$tmp"
    header="gzip $($bb wc -c < "$tmp") $header"
    file=$tmp
fi
printf '%s\n' "$header" >&3
$bb cat < "$file" >&3
IFS= read -r -t 4 ack <&3
test "$ack" = ok
'''
INPUT = r'''#!/bin/sh
set -eu
exec 3<>/dev/ozdisplay
printf 'input\n' >&3
IFS= read -r -t 3 response <&3
printf '%s\n' "$response"
'''


def _read_exact(conn, count, stop=None):
    chunks = bytearray()
    while len(chunks) < count:
        if stop is not None and stop.is_set():
            raise ValueError('display stopped')
        part = conn.recv(min(65536, count - len(chunks)))
        if not part:
            raise ValueError('truncated frame')
        chunks.extend(part)
    return bytes(chunks)


def _valid_input(data, width=WIDTH, height=HEIGHT):
    code = re.fullmatch(rb'code (?:down|up) ([1-9][0-9]{0,2})\n', data)
    if code:
        return int(code[1]) <= 255
    if _KEY.fullmatch(data):
        return True
    match = _MOUSE.fullmatch(data)
    return bool(match and int(match[1]) < width and int(match[2]) < height)


def update(conn, command, width, height, pixels, stop=None):
    compressed = re.fullmatch(rb'gzip ([0-9]{1,7}) (.+)\n', command)
    if compressed:
        command = compressed[2] + b'\n'
    rect = re.fullmatch(rb'rect ([0-9]{1,3}) ([0-9]{1,3}) ([0-9]{1,3}) ([0-9]{1,3})\n', command)
    if rect and pixels is not None:
        x, y, w, h = map(int, rect.groups())
        if not w or not h or x+w > width or y+h > height:
            raise ValueError('rectangle outside frame')
    elif command in (b'frame\n', b'frame 320 200\n', b'frame 640 400\n', b'frame 800 600\n'):
        w, h = (WIDTH, HEIGHT) if command == b'frame\n' else map(int, command.split()[1:])
    else:
        raise ValueError('invalid frame header')
    size = w*h*3
    if compressed:
        length = int(compressed[1])
        if not 0 < length <= size + 4096:
            raise ValueError('invalid compressed length')
        decoder = zlib.decompressobj(31)
        data = decoder.decompress(_read_exact(conn, length, stop), size+1)
        if len(data) != size or not decoder.eof or decoder.unused_data:
            raise ValueError('invalid compressed frame')
    else:
        data = _read_exact(conn, size, stop)
    if not rect:
        return w, h, bytearray(data)
    for row in range(h):
        offset = ((y+row)*width + x)*3
        pixels[offset:offset+w*3] = data[row*w*3:(row+1)*w*3]
    return width, height, pixels


@contextmanager
def display_channel(tmp, directory, *, ready=None, close_requested=None):
    """Serve display.sock; input datagrams arrive in directory."""
    if directory is None:
        yield
        return
    directory = Path(directory)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise PermissionError('input directory must be an existing private directory owned by this user')
    tmp = Path(tmp)
    share = tmp / 'display.sock'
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
            width, height, pixels = WIDTH, HEIGHT, None
            announced = closing = False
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
                            command = first
                            while not command.endswith(b'\n') and len(command) < 48:
                                command += _read_exact(conn, 1, stop)
                            if command.startswith((b'frame', b'rect', b'gzip')):
                                width, height, pixels = update(conn, command, width, height, pixels, stop)
                                target = directory / 'frame.ppm'
                                if target.is_symlink():
                                    raise ValueError('invalid frame target')
                                temp = directory / ('.frame.' + str(os.getpid()))
                                fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                                try:
                                    with os.fdopen(fd, 'wb') as out:
                                        out.write(f'P6\n{width} {height}\n255\n'.encode())
                                        out.write(pixels)
                                    os.replace(temp, target)
                                finally:
                                    temp.unlink(missing_ok=True)
                                conn.sendall(b'ok\n')
                                if not announced and ready is not None:
                                    ready()
                                    announced = True
                            elif command == b'input\n':
                                if not closing and close_requested is not None and close_requested():
                                    conn.sendall(b'close\n')
                                    closing = True
                                    conn.settimeout(0.1)
                                    continue
                                try:
                                    data = incoming.recv(256)
                                except BlockingIOError:
                                    data = b''
                                conn.sendall(data if data == b'close\n' or _valid_input(data, width, height) else b'none\n')
                            else:
                                break
                            conn.settimeout(0.1)
                        except (OSError, ValueError, zlib.error):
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
