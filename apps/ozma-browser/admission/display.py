"""Test two disposable X servers; never connect to the caller's display."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import selectors
import signal
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tests'))
from xdriver import Display


@contextmanager
def server(root):
    root.mkdir(mode=0o700)
    auth = root / 'authority'
    auth.touch(mode=0o600)
    env = dict(HOME=str(root), PATH='/usr/bin:/bin', LANG='C.UTF-8',
               GDK_BACKEND='x11', XAUTHORITY=str(auth), NO_AT_BRIDGE='1',
               XDG_RUNTIME_DIR=str(root), LIBGL_ALWAYS_SOFTWARE='1',
               GSETTINGS_BACKEND='memory', GIO_USE_VFS='local')
    # Xvfb reads the cookie at startup; clients need the assigned display ID.
    cookie = secrets.token_hex(16)

    def provision(number):
        subprocess.run(['xauth', '-q'], env=env, cwd=root, text=True, check=True,
                       input=f'add :{number} MIT-MAGIC-COOKIE-1 {cookie}\n',
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    provision(0)
    rd, wr = os.pipe()
    with os.fdopen(rd, 'rb') as reader, os.fdopen(wr, 'wb') as writer:
        proc = subprocess.Popen(['Xvfb', '-displayfd', str(wr), '-auth', str(auth),
                                 '-nolisten', 'tcp', '-screen', '0', '1100x760x24'],
                                env=env, cwd=root, pass_fds=(wr,), stderr=subprocess.DEVNULL)
        try:
            writer.close()
            with selectors.DefaultSelector() as selector:
                selector.register(reader, selectors.EVENT_READ)
                if not selector.select(10):
                    raise RuntimeError('Xvfb startup timeout')
            number = int(reader.readline())
            provision(number)
            env['DISPLAY'] = f':{number}'
            yield env
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def probe(env, expected):
    result = subprocess.run(['xdpyinfo'], env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=5)
    if (result.returncode == 0) != expected:
        raise RuntimeError('unexpected X server authorization result')


def client(binary):
    display = Display()
    browser = subprocess.Popen([binary])
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and browser.poll() is None:
            for window, title in display.windows().items():
                if title == 'Home — Ozma Browser':
                    display.focus(display.d, window, 2, 0)
                    display.keys('Control_L', 'q')
                    if browser.wait(timeout=6) != 0:
                        raise RuntimeError('browser did not exit cleanly')
                    return
            time.sleep(0.1)
        raise RuntimeError('no Home window')
    finally:
        if browser.poll() is None:
            browser.kill()
            browser.wait()
        display.close(display.d)


def exercise(binary):
    with tempfile.TemporaryDirectory(prefix='ozma-display-') as temp:
        root = Path(temp)
        with server(root / 'a') as a, server(root / 'b') as b:
            for own, other in ((a, b), (b, a)):
                probe(own, True)
                probe(dict(own, XAUTHORITY=str(root / 'absent')), False)
                probe(dict(own, DISPLAY=other['DISPLAY']), False)
            # Also require the application to fail before opening a web view.
            denied = subprocess.run([binary], env=dict(a, DISPLAY=b['DISPLAY']), cwd=root,
                                    timeout=8, capture_output=True)
            if denied.returncode != 1 or b'Cannot open a GTK display' not in denied.stderr:
                raise RuntimeError('browser did not refuse the mismatched display')
            args = ['dbus-run-session', '--', sys.executable, '-IB', '-c',
                    'import sys; sys.path.insert(0, sys.argv[1]); import display; display.client(sys.argv[2])',
                    str(Path(__file__).resolve().parent), str(binary)]
            session = subprocess.Popen(args, env=a, cwd=root, start_new_session=True,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                if session.wait(timeout=30) != 0:
                    raise RuntimeError('private browser session failed')
            finally:
                if session.poll() is None:
                    os.killpg(session.pid, signal.SIGKILL)
                    session.wait()
            probe(b, True)
    return dict(scope='disposable Xvfb display authorization only',
                input_elf_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                private_servers=2, matching_connections=2, missing_cookie_denials=2,
                crossed_display_denials=2, browser_mismatch_refused=True,
                browser_home_and_quit=True, independent_server_survived=True,
                supervisor_graphical_grant=False, compositor_isolation_proven=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    opts = parser.parse_args()
    path = opts.binary.resolve(strict=True)
    print(json.dumps(exercise(path), indent=2))
