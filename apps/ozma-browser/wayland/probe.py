"""Linux/Ubuntu Noble private Wayland integration test."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import subprocess as sp
import tempfile
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = Path(__file__).resolve().parent
RELEASE = 'd2ff1cd7f42114eaf95727da8c7ae9303af1d0812b78e89d976069f5674fa527'
VERSION = '13.0.0-4build3'
PACKAGES = {
    'libweston-13-0': 'ad6a150d0a21674a797091107617ddc9884a9c8b5a4edd1465636b419b05b88f',
    'weston': 'bcf6f344c6d5bede9f3f601be1015b0550fa31dd8c7b3e51ac0fe34702dac73c',
}


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def verify(path, digest):
    check(hashlib.sha256(path.read_bytes()).hexdigest() == digest, 'digest mismatch')


def prepare(root, env):
    browser = root / 'ozma-browser'
    shutil.copyfile(HERE.parent / 'target/release/ozma-browser', browser)
    browser.chmod(0o700)
    verify(browser, RELEASE)
    sp.run(['apt-get', 'download', *[f'{p}:amd64={VERSION}' for p in PACKAGES]],
           cwd=root, env=env, check=True, stdout=sp.DEVNULL, timeout=60)
    for name, digest in PACKAGES.items():
        deb = root / f'{name}_{VERSION}_amd64.deb'
        verify(deb, digest)
        sp.run(['dpkg-deb', '-x', deb, 'host'], cwd=root, env=env, check=True)
    return browser


@contextmanager
def process(cmd, env):
    with sp.Popen(cmd, cwd=env['HOME'], env=env, start_new_session=True,
                  stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.PIPE) as child:
        try:
            yield child
        finally:
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(child.pid, sig)
                except ProcessLookupError:
                    break
                try:
                    child.wait(timeout=2)
                except sp.TimeoutExpired:
                    continue


def reap():
    # Linux subreaper collects orphaned WebKit helpers, including new sessions.
    for _ in range(100):
        try:
            if os.waitpid(-1, os.WNOHANG)[0]:
                continue
        except ChildProcessError:
            return
        for pid in Path(f'/proc/self/task/{os.getpid()}/children').read_text().split():
            try:
                os.kill(int(pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
        time.sleep(.02)
    raise RuntimeError('children remain')


class Trace:
    def __init__(self):
        self.shell = self.buffer = self.frame = False
        self.surfaces = {}
        self.top = None
        self.pending = set()
        self.committed = set()
        self.attached = False

    def feed(self, line):
        mapping = re.search(rb'get_xdg_surface\(new id (xdg_surface[@#]\d+), (wl_surface[@#]\d+)\)', line)
        if mapping:
            self.surfaces[mapping[1]] = mapping[2]
        top = re.search(rb'(xdg_surface[@#]\d+)\.get_toplevel\(', line)
        if top:
            self.top = self.surfaces.get(top[1])
            self.shell = self.top is not None
        match = re.search(rb'(wl_surface[@#]\d+)\.(attach|frame|commit)\((.*)', line)
        if match and match[1] == self.top:
            surface, op, args = match.groups()
            if op == b'attach':
                self.attached = args.startswith(b'wl_buffer')
            callback = re.match(rb'new id (wl_callback[@#]\d+)', args)
            if op == b'frame' and callback:
                self.pending.add(callback[1])
            if op == b'commit':
                if self.attached:
                    self.buffer = True
                    self.committed.update(self.pending)
                self.pending.clear()
        done = re.search(rb'(wl_callback[@#]\d+)\.done\(', line)
        if done and done[1] in self.committed:
            self.frame = True

    def read(self, stream):
        for line in stream:
            self.feed(line)


class Page(BaseHTTPRequestHandler):
    timeout = 2

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != '/':
            return self.send_error(404)
        self.server.loaded = True
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.end_headers()
        self.wfile.write(b'''<!doctype html><h1>Ozma</h1><script>
        const h = document.querySelector('h1');
        h.append(' ' + (6 * 7));
        requestAnimationFrame(() => requestAnimationFrame(() => {
          if (h.offsetWidth && document.visibilityState === 'visible')
            fetch('/dom', {method:'POST', body:h.innerText});
        }));</script>''')

    def do_POST(self):
        if (self.path != '/dom' or self.headers.get('Content-Length') != '7'
                or self.rfile.read(7) != b'Ozma 42'):
            return self.send_error(400)
        self.server.dom = True
        self.send_response(204)
        self.end_headers()


def exercise(root, env, browser, server):
    lib = root / 'host/usr/lib/x86_64-linux-gnu'
    modules = [lib / 'libweston-13/headless-backend.so', lib / 'weston/kiosk-shell.so']
    host = dict(env, LD_LIBRARY_PATH=f'{lib}:{lib}/weston', WAYLAND_DEBUG='server',
                WESTON_MODULE_MAP=';'.join(f'{m.name}={m}' for m in modules))
    sock = root / 'wl'
    cmd = [root / 'host/usr/bin/weston', '--no-config', '-B', 'headless',
           '--renderer=pixman', '--shell=kiosk-shell.so', '-S', sock.name]
    trace = Trace()
    with process(cmd, host) as weston:
        reader = threading.Thread(target=trace.read, args=(weston.stderr,), daemon=True)
        reader.start()
        for _ in range(250):
            if sock.is_socket():
                break
            time.sleep(.02)
        check(sock.is_socket() and sock.stat().st_uid == os.getuid(), 'private socket absent')
        url = f'http://127.0.0.1:{server.server_port}/'
        client = dict(env, GDK_BACKEND='wayland', NO_AT_BRIDGE='1', GSETTINGS_BACKEND='memory')
        with process([browser, url], dict(client, WAYLAND_DISPLAY='missing')) as wrong:
            err = wrong.communicate(timeout=8)[1]
            check(wrong.returncode > 0 and b'Cannot open a GTK display.' in err,
                  'wrong endpoint did not fail at GTK')
        server.timeout = .1
        server.loaded = server.dom = False
        server.handle_request()
        check(not server.loaded and not server.dom and not trace.shell, 'negative control failed')
        with process([browser, url], dict(client, WAYLAND_DISPLAY=sock.name)) as app:
            end = time.monotonic() + 20
            while time.monotonic() < end and not (server.dom and trace.frame):
                check(app.poll() is None and weston.poll() is None, 'unexpected process exit')
                server.handle_request()
            check(trace.frame, 'no compositor buffer/commit/callback')
            check(server.loaded and server.dom, 'no visible DOM callback')
            check(app.poll() is None and weston.poll() is None, 'host or GUI exited')
    reader.join(2)
    check(not reader.is_alive() and not sock.exists(), 'Weston shutdown failed')


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    check(ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0, 'subreaper unavailable')
    with tempfile.TemporaryDirectory(dir=HERE, prefix='.w') as temp:
        root = Path(temp)
        env = dict(PATH='/usr/bin:/bin', HOME=temp, XDG_RUNTIME_DIR=temp, TMPDIR=temp,
                   LANG='C.UTF-8', DBUS_SESSION_BUS_ADDRESS='unix:path=' + temp + '/no-bus',
                   DBUS_SYSTEM_BUS_ADDRESS='unix:path=' + temp + '/no-system')
        browser = prepare(root, env)
        check(root.stat().st_mode & 0o777 == 0o700 and root.stat().st_uid == os.getuid(),
              'unsafe runtime')
        try:
            with HTTPServer(('127.0.0.1', 0), Page) as server:
                exercise(root, env, browser, server)
        finally:
            reap()
    check(not root.exists() and server.fileno() == -1, 'cleanup incomplete')
    print(json.dumps(dict(release=RELEASE, weston=VERSION, backend='headless/pixman',
                          runtime='0700 owner socket', wrong_endpoint='GTK refused',
                          gui='xdg toplevel, buffer commit, matching frame callback',
                          loopback='visible DOM POST matched', cleanup='passed'), indent=2))


if __name__ == '__main__':
    main()
