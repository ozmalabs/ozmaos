"""python3 -B tests/tabs.py /absolute/path/ozma-browser [--output report.json]

Linux; same X11 and D-Bus dependencies as smoke.py. The JSON report contains
only fixed labels and aggregate measurements. Incomplete samples fail the run.
"""

import argparse
from collections import Counter
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import resource
import signal
import subprocess
import sys
import tempfile
from threading import Lock, Thread
import time

from smoke import terminate, wait_for
from xdriver import Display


class Pages(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        name = self.path[1:]
        if name not in ('alpha', 'beta', 'gamma', 'alpha-next', 'beta-next'):
            self.send_error(404)
            return
        with self.server.lock:
            self.server.hits[name] += 1
            visit = self.server.hits[name]
        body = f'''<!doctype html><title>Loading</title><p>{name}</p>
<script>
let ticks = 0;
setInterval(() => {{ document.title = 'Probe {name} {visit} tick ' + ++ticks + '!'; }}, 200);
</script>'''.encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def pages():
    with ThreadingHTTPServer(('127.0.0.1', 0), Pages) as server:
        server.hits = Counter()
        server.lock = Lock()
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f'http://127.0.0.1:{server.server_port}/', server.hits
        finally:
            server.shutdown()
            thread.join()


def tree(root):
    # Include children forked from any thread. Start times distinguish reused PIDs.
    pending = [root]
    found = {}
    while pending:
        pid = pending.pop()
        if pid in found:
            continue
        directory = Path('/proc') / str(pid)
        fields = (directory / 'stat').read_bytes().rsplit(b') ', 1)[1].split()
        if fields[0] == b'Z':
            continue
        found[pid] = fields[19]
        for task in (directory / 'task').iterdir():
            pending.extend(map(int, (task / 'children').read_bytes().split()))
    return found


METRICS = ('processes', 'pss_kib', 'rss_kib')


def measure(root):
    # Allow renderer teardown, then retry if a process or thread disappears.
    time.sleep(1)
    for _ in range(5):
        try:
            before = tree(root)
            pss = rss = missing = 0
            for pid in before:
                try:
                    lines = Path(f'/proc/{pid}/smaps_rollup').read_bytes().splitlines()
                    values = {line.split()[0]: int(line.split()[1]) for line in lines
                              if line.startswith((b'Pss:', b'Rss:'))}
                    pair = values[b'Pss:'], values[b'Rss:']
                except (OSError, KeyError, ValueError, IndexError):
                    missing += 1
                    continue
                pss += pair[0]
                rss += pair[1]
            if before and before == tree(root) and not missing:
                return dict(processes=len(before), pss_kib=pss, rss_kib=rss,
                            missing_rollups=0, complete=True)
            reason = 'missing rollups' if missing else 'unstable process tree'
        except (OSError, IndexError, ValueError):
            reason = 'unreadable process tree'
        time.sleep(0.15)
    return dict(processes=None, pss_kib=None, rss_kib=None, complete=False,
                error=reason, missing_rollups=missing if reason == 'missing rollups' else None)


def exercise(binary, report):
    x = Display()
    samples = report['samples']
    with pages() as (base, hits):
        browser = subprocess.Popen([binary, base + 'alpha'])
        try:
            def wait(label, predicate):
                report['step'] = label
                return wait_for(label, predicate, browser)

            win = wait('initial window', lambda: next((w for w, title in x.windows().items()
                                                       if 'Probe alpha ' in title), None))
            x.focus(x.d, win, 2, 0)

            def page(name, visit=1, after=0):
                def ready():
                    match = re.search(rf'Probe {name} (\d+) tick (\d+)!', x.title(win))
                    if match:
                        generation, tick = map(int, match.groups())
                        if generation == hits[name] and (visit is None or generation == visit):
                            return tick if tick > after else None
                return wait('live page ' + name, ready)

            def new(name):
                x.keys('Control_L', 't')
                wait('new Home tab', lambda: 'Home' in x.title(win))
                x.address(base + name)  # Ctrl+L, type and commit
                return page(name)

            def sample(label, tabs):
                report['step'] = label
                current = measure(browser.pid)
                current.update(stage=label, tabs=tabs)
                previous = samples[-1] if samples else current
                current['delta_from_previous'] = {
                    key: current[key] - previous[key] for key in METRICS
                } if current['complete'] and previous['complete'] else None
                samples.append(current)

            alpha = page('alpha')
            sample('one', 1)
            beta = new('beta')
            sample('two', 2)
            gamma = new('gamma')
            sample('three', 3)

            # Revisit each document: the original response number must still
            # match, and its JS timer must advance beyond the previous title.
            x.keys('Control_L', 'Page_Up')
            page('beta', after=beta)
            x.keys('Control_L', 'Page_Up')
            page('alpha', after=alpha)
            x.address(base + 'alpha-next')
            page('alpha-next')
            x.keys('Control_L', 'Page_Down')
            page('beta')
            x.address(base + 'beta-next')
            page('beta-next')
            x.keys('Control_L', 'Page_Up')
            page('alpha-next')
            x.keys('Alt_L', 'Left')
            # History restoration may use the back-forward cache or refetch.
            page('alpha', visit=None)
            x.keys('Control_L', 'Page_Down')
            page('beta-next')
            x.keys('Alt_L', 'Left')
            page('beta', visit=None)
            x.keys('Control_L', 'Page_Down')
            page('gamma', after=gamma)
            x.keys('Control_L', 'w')
            page('beta', visit=None)
            sample('closed third', 2)
            if hits['gamma'] != 1:
                raise RuntimeError('unexpected reload')
            x.keys('Control_L', 'Shift_L', 't')
            page('gamma', visit=2)
            x.keys('Control_L', 'w')
            page('beta', visit=None)
            x.keys('Control_L', 'w')
            page('alpha', visit=None)
            sample('closed to one', 1)
            report['step'] = 'Ctrl+Q'
            x.keys('Control_L', 'q')
            if browser.wait(timeout=8) != 0:
                raise RuntimeError('unclean exit')
            report['gui_passed'] = True
        finally:
            if browser.poll() is None:
                browser.kill()
                browser.wait()
            x.close(x.d)


def worker(binary):
    report = dict(gui_passed=False, samples=[], step='startup',
                  scope='Browser and descendants; smaps_rollup totals in KiB. RSS can '
                        'double-count shared pages. Deltas are whole-tree changes, '
                        'not exclusive per-tab memory. First delta is zero by definition.')
    try:
        exercise(binary, report)
    except Exception as exc:
        report['error'] = type(exc).__name__
    samples = report['samples']
    report['memory_complete'] = len(samples) == 5 and all(s['complete'] for s in samples)
    Path('result.json').write_text(json.dumps(report))


def run(binary):
    with tempfile.TemporaryDirectory(prefix='ozma-tabs-', dir='/tmp') as home:
        env = dict(PATH='/usr/bin:/bin', HOME=home, LANG='C.UTF-8', GDK_BACKEND='x11',
                   GSETTINGS_BACKEND='memory', GIO_USE_VFS='local', NO_AT_BRIDGE='1',
                   GTK_IM_MODULE='gtk-im-context-simple', LIBGL_ALWAYS_SOFTWARE='1')
        for key in ('XDG_RUNTIME_DIR', 'XDG_DATA_HOME', 'XDG_CONFIG_HOME',
                    'XDG_STATE_HOME', 'XDG_CACHE_HOME', 'TMPDIR'):
            env[key] = os.path.join(home, key)
            os.mkdir(env[key], 0o700)
        command = ['xvfb-run', '-a', 'dbus-run-session', '--', sys.executable, '-IB', '-c',
                   'import sys; sys.path.insert(0, sys.argv[1]); import tabs; '
                   'tabs.worker(sys.argv[2])', str(Path(__file__).resolve().parent), binary]
        runner = subprocess.Popen(command, cwd=home, env=env, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  start_new_session=True)
        try:
            status = runner.wait(timeout=90)
        except subprocess.TimeoutExpired:
            raise SystemExit('Private tab session timed out')
        finally:
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(runner.pid, sig)
                except ProcessLookupError:
                    break
                time.sleep(0.2)
            runner.wait()
        if status:
            raise SystemExit(f'Private tab session failed (exit {status})')
        return json.loads((Path(home) / 'result.json').read_text())


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not args.binary.is_absolute() or not args.binary.is_file() or not os.access(args.binary, os.X_OK):
        parser.error('expected an absolute path to an executable')
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.signal(signal.SIGTERM, terminate)
    result = run(args.binary)
    text = json.dumps(result, indent=2) + '\n'
    if args.output:
        args.output.write_text(text)
    print(text, end='')
    sys.exit(0 if result['gui_passed'] and result['memory_complete'] else 1)
