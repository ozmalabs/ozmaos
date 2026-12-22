#!/usr/bin/env python3
"""Explicit text exchange with a cooperative AppImage guest.

The virtio-serial port is exposed in the guest as /dev/ozclipboard. QEMU
keeps the host connection open across both length-framed operations.
"""
from contextlib import contextmanager
from pathlib import Path
import os
import socket
import threading
import unicodedata


MAX_BYTES = 4096

# BusyBox ash helpers. Both use one persistent descriptor and length framing.
COPY = """#!/bin/sh
exec 3<>/dev/ozclipboard
tmp=$(/bin/busybox mktemp /tmp/copy.XXXXXX) || exit 1
trap '/bin/busybox rm -f "$tmp"' EXIT
/bin/busybox dd bs=1 count=4097 of="$tmp" 2>/dev/null
length=$(/bin/busybox wc -c < "$tmp")
[ "$length" -le 4096 ] || exit 1
printf 'C %s\\n' "$length" >&3
/bin/busybox dd bs=1 count="$length" if="$tmp" >&3 2>/dev/null
IFS= read -r response <&3
[ "$response" = ok ]
"""
PASTE = """#!/bin/sh
exec 3<>/dev/ozclipboard
printf 'P\\n' >&3
IFS= read -r length <&3 || exit 1
case "$length" in ''|*[!0-9]*) exit 1;; esac
/bin/busybox dd bs=1 count="$length" <&3 2>/dev/null
"""


def _validate(text):
    if not isinstance(text, str):
        raise TypeError('clipboard text must be str')
    data = text.encode('utf-8')
    if len(data) > MAX_BYTES:
        raise ValueError('clipboard text exceeds 4096 UTF-8 bytes')
    if any(unicodedata.category(char) == 'Cc' and char not in '\t\n' for char in text):
        raise ValueError('clipboard text contains a disallowed control character')
    return data


@contextmanager
def clipboard_channel(tmp, send_text=None, receive_path=None):
    """Serve at most one explicitly authorized text read and/or write.

    ``send_text`` is sent verbatim to a guest PASTE operation. A guest COPY
    operation is saved only when ``receive_path`` was explicitly supplied;
    that path is created exclusively with private permissions.
    """
    if send_text is None and receive_path is None:
        yield
        return
    payload = _validate(send_text) if send_text is not None else None
    target = Path(receive_path) if receive_path is not None else None
    sock_path = Path(tmp) / 'clipboard.sock'
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(sock_path))
    os.chmod(sock_path, 0o600)
    listener.listen(1)
    listener.settimeout(0.2)
    stopping = threading.Event()
    permissions = {'send': payload is not None, 'receive': target is not None}
    active = {'conn': None}

    def broker():
        while not stopping.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            active['conn'] = conn
            with conn:
                try:
                    while not stopping.is_set():
                        line = bytearray()
                        while len(line) < 32 and not line.endswith(b'\n'):
                            part = conn.recv(1)
                            if not part:
                                break
                            line.extend(part)
                        line = bytes(line)
                        if not line:
                            break
                        if line == b'P\n':
                            if not permissions['send']:
                                conn.sendall(b'error\n')
                                continue
                            permissions['send'] = False
                            conn.sendall(str(len(payload)).encode() + b'\n' + payload)
                        elif line.startswith(b'C ') and line.endswith(b'\n'):
                            raw_length = line[2:-1]
                            if not raw_length.isdigit() or len(raw_length) > 4:
                                conn.sendall(b'error\n')
                                break
                            size = int(raw_length)
                            if size > MAX_BYTES:
                                conn.sendall(b'error\n')
                                break
                            data = bytearray()
                            while len(data) < size:
                                chunk = conn.recv(size - len(data))
                                if not chunk:
                                    break
                                data.extend(chunk)
                            data = bytes(data)
                            if len(data) != size or not permissions['receive']:
                                conn.sendall(b'error\n')
                                continue
                            try:
                                decoded = data.decode('utf-8')
                                _validate(decoded)
                                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                                with os.fdopen(fd, 'wb') as output:
                                    output.write(data)
                            except (UnicodeDecodeError, ValueError, OSError):
                                conn.sendall(b'error\n')
                                continue
                            permissions['receive'] = False
                            conn.sendall(b'ok\n')
                        else:
                            conn.sendall(b'error\n')
                except OSError:
                    pass
                finally:
                    active['conn'] = None

    worker = threading.Thread(target=broker, name='appimage-clipboard', daemon=True)
    worker.start()
    try:
        yield
    finally:
        stopping.set()
        listener.close()
        conn = active['conn']
        if conn is not None:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        worker.join()
        try:
            sock_path.unlink()
        except FileNotFoundError:
            pass
