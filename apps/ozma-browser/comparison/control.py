"""Private Linux browser controls. Run directly with Python 3.11+."""
import ctypes
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time
import tomllib

HERE = Path(__file__).resolve().parent
APP = HERE.parent
sys.path.insert(0, str(APP / 'tests'))
from tabs import measure, tree
from xdriver import Display

DOC = b'''<!doctype html><title>Working</title><main></main><script>
const list = document.querySelector('main');
const tab = Number(location.pathname.slice(1));
const batch = document.createDocumentFragment();
for (let i=0; i<2048; ++i) {
  const row = document.createElement('div');
  row.innerHTML = '<span>Item</span> <b></b>';
  row.lastChild.textContent = (i*37 + tab*11) % 997;
  batch.append(row);
}
list.append(batch);
Promise.resolve().then(() => {
  for (const n of list.querySelectorAll('div:nth-child(3n) b'))
    n.textContent = Number(n.textContent)*2;
  return [...list.querySelectorAll('b')];
}).then(nodes => {
  const sum = nodes.reduce((s,n,i) => s + (i+1)*Number(n.textContent),0);
  const result = `Done-${tab}-${nodes.length}-${sum}-ok`;
  document.title = result;
  return fetch('/'+result);
});
</script>'''


def expected(tab):
    total = sum(i * (((i-1)*37 + tab*11) % 997) * (2 if i%3 == 0 else 1)
                for i in range(1, 2049))
    return f'Done-{tab}-2048-{total}-ok'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path in ('/1', '/2', '/3'):
            self.server.loads.append(int(self.path[1]))
            body = DOC
        elif self.path[1:] in {expected(i) for i in range(1, 4)}:
            self.server.results.append(self.path[1:])
            body = b''
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)


def observe(x, browser, server, tab):
    end = time.monotonic() + 10
    while time.monotonic() < end:
        if browser.poll() is not None:
            raise RuntimeError('browser exited')
        for win, title in x.windows().items():
            if expected(tab) in title and expected(tab) in server.results:
                x.focus(x.d, win, 2, 0)
                return
        time.sleep(.08)
    raise RuntimeError('result or title timeout')


def version(name, binary):
    if name == 'ozma':
        v = tomllib.loads((APP/'Cargo.toml').read_text())['package']['version']
        lib = ctypes.CDLL('libwebkit2gtk-4.1.so.0')
        webkit = '.'.join(str(getattr(lib, f'webkit_get_{part}_version')())
                          for part in ('major','minor','micro'))
        return f'{v} (manifest), WebKitGTK {webkit}'
    text = sp.check_output([binary, '--version'], timeout=5, text=True)
    return re.search(r'(?:Mozilla Firefox|Chromium|Google Chrome for Testing|Google Chrome) \d+(?:\.\d+)+', text).group()


def renderers(root, name):
    count = filtered = 0
    try:
        for pid in tree(root):
            proc = Path('/proc') / str(pid)
            args = (proc/'cmdline').read_bytes().split(b'\0')
            comm = (proc/'comm').read_text().strip()
            matches = {'ozma': args[0].endswith(b'WebKitWebProcess'),
                       'firefox': comm.startswith(('Web Content', 'Isolated Web')),
                       'chromium': b'--type=renderer' in b' '.join(args).split()}
            if not matches[name]:
                continue
            count += 1
            status = (proc/'status').read_text().splitlines()
            filtered += 'Seccomp:\t2' in status and 'NoNewPrivs:\t1' in status
    except OSError:
        return None
    return dict(candidates=count, seccomp_filter_and_no_new_privs=filtered)


def cleanup(browser, x, focused):
    if focused and browser.poll() is None:
        for _ in range(3):
            x.keys('Control_L', 'w')
            time.sleep(.3)
            if browser.poll() is not None:
                break
    try:
        browser.wait(timeout=5)
    except sp.TimeoutExpired:
        browser.kill()
        browser.wait(timeout=2)
    # As a child subreaper, also collect double-forked helpers.
    end = time.monotonic() + 3
    while time.monotonic() < end:
        try:
            if os.waitpid(-1, os.WNOHANG)[0] == 0:
                time.sleep(.1)
        except ChildProcessError:
            return dict(exit_code=browser.returncode, descendants_remaining=0)
    return dict(exit_code=browser.returncode, descendants_remaining=len(tree(os.getpid()))-1)


def run(name, binary):
    if os.getuid() == 0 or socket.if_nameindex() != [(1, 'lo')]:
        raise RuntimeError('isolation')
    if ctypes.CDLL(None).prctl(36, 1, 0, 0, 0):  # PR_SET_CHILD_SUBREAPER
        raise RuntimeError('subreaper')
    x = Display()
    report = dict(engine=name, version=version(name, binary), samples={})
    if name == 'ozma':
        report['release_sha256'] = hashlib.sha256(Path(binary).read_bytes()).hexdigest()
    profile = Path.home()/'profile'
    profile.mkdir()
    args = {'ozma': [], 'firefox': ['-no-remote', '-profile', str(profile)],
            'chromium': [f'--user-data-dir={profile}', '--no-first-run',
                         '--no-default-browser-check']}[name]
    with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
        server.loads, server.results = [], []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f'http://127.0.0.1:{server.server_port}/'
        browser = sp.Popen([binary, *args, base+'1'], stdout=sp.DEVNULL, cwd=Path.home())
        focused = False
        try:
            for tab in (1, 2, 3):
                if tab > 1:
                    x.keys('Control_L', 't')
                    time.sleep(.5)
                    x.address(base+str(tab))
                observe(x, browser, server, tab)
                focused = True
                if tab == 3:
                    for previous in (2, 1, 3):
                        x.keys('Control_L', 'Page_Up')
                        observe(x, browser, server, previous)
                if tab in (1, 3):
                    sample = measure(browser.pid)
                    sample['renderer_probe'] = renderers(browser.pid, name)
                    if server.loads != list(range(1, tab+1)) or server.results != [
                            expected(i) for i in range(1, tab+1)]:
                        raise RuntimeError('load sequence mismatch')
                    report['samples'][str(tab)] = sample
        except RuntimeError as error:
            report['abstention'] = str(error)
        finally:
            report['cleanup'] = cleanup(browser, x, focused)
            server.shutdown()
            x.close(x.d)
        report.update(loads=server.loads, results=server.results)
    return report


def isolated(name, binary):
    # Keep a shell as PID 1 so xvfb-run can receive SIGUSR1.
    script = '''set -eu
/usr/sbin/ip link set lo up
mount --bind "$HOME" /mnt
export HOME=/mnt TMPDIR=/mnt XDG_RUNTIME_DIR=/mnt
unshare -U --map-user=1000 --map-group=1000 xvfb-run -a dbus-run-session --config-file=bus.conf -- "$@"
exit 0'''
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        env = dict(PATH='/usr/bin:/bin', HOME=tmp, XDG_RUNTIME_DIR=tmp,
                   TMPDIR=tmp, LANG='C.UTF-8', GDK_BACKEND='x11')
        cmd = ['/usr/bin/timeout', '-k', '2', '55', '/usr/bin/unshare', '-Urnpf',
               '--kill-child', '--mount-proc', 'sh', '-c', script,
               'control', '/usr/bin/python3', '-B', __file__, '--inner', name, binary]
        result = sp.run(cmd, env=env, capture_output=True, cwd=HERE)
        if result.returncode:
            return dict(engine=name, abstention='isolated runner failed', code=result.returncode)
        for line in result.stdout.splitlines():
            if line.startswith(b'CONTROL:'):
                return json.loads(line[8:])
        return dict(engine=name, abstention='missing runner report')


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--inner':
        print('CONTROL:' + json.dumps(run(*sys.argv[2:])))
    elif len(sys.argv) == 3:
        engines = [('ozma', APP/'target/release/ozma-browser'),
                   ('firefox', sys.argv[1]), ('chromium', sys.argv[2])]
        reports = [isolated(name, binary) for name, binary in engines]
        print(json.dumps(dict(document_sha256=hashlib.sha256(DOC).hexdigest(),
                              runs=reports), indent=2))
    else:
        sys.exit('usage: python3 -B control.py /absolute/firefox /absolute/chrome')
