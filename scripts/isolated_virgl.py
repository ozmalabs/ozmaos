#!/usr/bin/env python3
"""Fail-closed launcher for a separate vhost-user virgl renderer.

The renderer implementation and its CLI vary by distro. This adapter accepts
only the documented vhost-user-gpu argument contract below; it never falls
back to QEMU's in-process GL path.
"""

import os
import re
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path


def renderer_command(binary, node, sock):
    if not re.fullmatch(r"/dev/dri/renderD[0-9]+", str(node)):
        raise ValueError("expected a DRM render node")
    if Path(node).is_symlink() or not Path(node).is_char_device():
        raise ValueError("render node is not a character device")
    # vhost-user-gpu's stable vhost-user endpoint options. Require virgl to be
    # advertised by this installed binary before starting anything.
    help_text = subprocess.run(
        [binary, "--help"], check=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=5
    ).stdout
    required = ("--socket-path", "--render-node", "--virgl")
    if not all(option in help_text for option in required):
        raise RuntimeError("renderer lacks required vhost-user virgl options")
    return [binary, "--socket-path", str(sock), "--render-node", str(node), "--virgl"]


@contextmanager
def renderer(tmp, node):
    root = Path(tmp)
    if (root / "trusted-virgl").exists() or root.stat().st_mode & 0o077:
        raise ValueError("isolated renderer requires a dedicated private guest directory")
    sock = root / "gpu.sock"
    cmd = renderer_command("/usr/lib/qemu/vhost-user-gpu", node, sock)
    # A fresh interpreter avoids preexec_fn in a multithreaded launcher.
    cmd = [sys.executable, "-I", Path(__file__).resolve(), str(os.getpid()), *cmd]
    with subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        cwd=root,
        env={"PATH": "/usr/bin:/bin", "HOME": str(root)},
    ) as child:
        try:
            deadline = time.monotonic() + 5
            while not sock.is_socket() and child.poll() is None and time.monotonic() < deadline:
                time.sleep(0.02)
            if child.poll() is not None or not sock.is_socket():
                raise RuntimeError("isolated renderer unavailable")
            yield child.pid
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


if __name__ == "__main__":
    import ctypes
    import signal

    parent = int(sys.argv[1])
    if ctypes.CDLL(None).prctl(1, signal.SIGKILL, 0, 0, 0) or os.getppid() != parent:
        raise SystemExit("renderer launcher unavailable")
    os.execv(sys.argv[2], sys.argv[2:])
