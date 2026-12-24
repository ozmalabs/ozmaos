"""Run with xvfb-run -a dbus-run-session -- python3 verify_sandbox.py /absolute/path/to/ozma-browser."""
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import tempfile
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Event


def descendants(pid):
    # WebKit may launch the renderer through a bubblewrap supervisor.
    pending = [Path('/proc') / str(pid)]
    seen = set()
    while pending:
        parent = pending.pop()
        for task in (parent / 'task').iterdir():
            try:
                children = (task / 'children').read_text().split()
            except FileNotFoundError:  # worker thread exited
                continue
            for child in children:
                if child not in seen:
                    seen.add(child)
                    proc = Path('/proc') / child
                    yield proc
                    pending.append(proc)


def verify(pid):
    browser_ns = os.readlink(f'/proc/{pid}/ns/mnt')
    found = False
    for proc in descendants(pid):
        exe = os.readlink(proc / 'exe')
        if Path(exe).name != 'WebKitWebProcess':
            continue
        namespace = os.readlink(proc / 'ns/mnt')
        status = dict(line.split(':', 1) for line in (proc / 'status').read_text().splitlines())
        seccomp = status.get('Seccomp', 'missing').strip()
        nnp = status.get('NoNewPrivs', 'missing').strip()
        print(f'{exe} pid={proc.name} mount={namespace} browser={browser_ns} '
              f'Seccomp={seccomp} NoNewPrivs={nnp}')
        if namespace == browser_ns or seccomp != '2' or nnp != '1':
            raise SystemExit('FAIL: WebKit sandbox evidence missing or incorrect')
        found = True
    if not found:
        raise SystemExit('FAIL: no WebKitWebProcess descendant identified via /proc/exe')


def run(binary):
    callback = '/' + secrets.token_hex(16)
    requested = Event()
    fetched = Event()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == '/':
                requested.set()
                self.send_response(200)
                self.send_header('Content-Type', 'text/html')
                self.end_headers()
                self.wfile.write(f'<script>fetch("{callback}")</script>'.encode())
            elif self.path == callback:
                self.send_response(204)
                self.end_headers()
                fetched.set()
            else:
                self.send_error(404)

    with tempfile.TemporaryDirectory() as home, ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
        env = {key: os.environ[key] for key in ('DISPLAY', 'DBUS_SESSION_BUS_ADDRESS', 'XAUTHORITY')
               if key in os.environ}
        env.update(HOME=home, PATH=os.defpath, LANG='C.UTF-8', XDG_RUNTIME_DIR=home + '/run',
                   GIO_USE_VFS='local')
        os.mkdir(env['XDG_RUNTIME_DIR'], 0o700)
        server.timeout = 0.2
        url = f'http://127.0.0.1:{server.server_port}/'
        with subprocess.Popen([binary, url], env=env, cwd=home, start_new_session=True) as browser:
            try:
                deadline = time.monotonic() + 30
                while not fetched.is_set() and time.monotonic() < deadline:
                    if os.waitid(os.P_PID, browser.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
                        raise SystemExit('FAIL: browser exited before JavaScript fetch')
                    server.handle_request()
                verify(browser.pid)
                if not fetched.is_set():
                    missing = 'JavaScript fetch' if requested.is_set() else 'initial page request'
                    raise SystemExit(f'FAIL: timed out waiting for {missing}')
            finally:
                try:
                    os.killpg(browser.pid, signal.SIGTERM)
                    browser.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    os.killpg(browser.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
    print('PASS: JavaScript fetch and WebKit sandbox verified')


if __name__ == '__main__':
    if len(sys.argv) != 2 or not os.path.isabs(sys.argv[1]):
        raise SystemExit(__doc__)
    try:
        run(sys.argv[1])
    except OSError as error:
        raise SystemExit(f'FAIL: unable to complete sandbox check: {error}') from error
