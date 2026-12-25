"""python3 -B tests/pressure.py /absolute/path/ozma-browser [--output report.json]

Linux, same dependencies as tabs.py. Each mode gets a fresh profile, Xvfb and
session bus. Whole-tree PSS differences are observations, not a savings target.
"""

import argparse
import errno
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
from threading import Thread
import time

from smoke import terminate, wait_for
from tabs import measure
from pressure_display import Display


HOMES = 5
HOLD = 12
STAGES = ('live pair', 'inactive Homes', 'revisited pair')
DESTINATIONS = [f'check{i}' for i in range(HOMES)]


class Probe(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        name = self.path[1:]
        if name == 'submit':
            self.respond(name, '''<form method=post action=/receipt>
                <input name=probe value=once></form>
                <script>document.forms[0].submit()</script>''')
        elif name in ('live', 'anchor', *DESTINATIONS):
            self.document(name)
        else:
            if name == 'receipt':  # A GET in place of a POST is also a replay.
                self.server.hits['wrong method'] += 1
            self.send_error(404)

    def do_POST(self):
        if (self.path != '/receipt' or int(self.headers.get('Content-Length', 0)) != 10
                or self.rfile.read(10) != b'probe=once'):
            self.server.hits['unexpected POST'] += 1
            self.send_error(400)
            return
        self.document('receipt')

    def document(self, name):
        # The nonce stays in this JS heap and the edited field has no HTML
        # default. A fresh document (even from cache) cannot pass the revisit.
        self.respond(name, f'''<form><input id=draft></form><script>
            const field = document.getElementById('draft');
            const nonce = crypto.getRandomValues(new Uint32Array(1))[0];
            field.value = 'unsaved-' + nonce;
            let tick = 0;
            setInterval(() => {{
                document.title = field.value === 'unsaved-' + nonce
                    ? 'Probe {name} ' + nonce + ' ' + ++tick + '!' : 'Lost';
            }}, 200);
        </script>''')

    def respond(self, name, html):
        self.server.hits[name] += 1
        body = ('<!doctype html>' + html).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def fixture():
    with ThreadingHTTPServer(('127.0.0.1', 0), Probe) as server:
        server.hits = Counter()
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f'http://127.0.0.1:{server.server_port}/', server.hits
        finally:
            server.shutdown()
            thread.join()


def residency(log, enabled):
    log.seek(0)
    lines = [line.strip() for line in log if b'OZMA_RESIDENCY' in line]
    if not enabled and not lines:
        return None
    if len(lines) != 1:
        raise ValueError('missing or duplicate summary')
    match = re.fullmatch(rb'OZMA_RESIDENCY suspended=(\d+) restored=(\d+)(?:\s+.*)?', lines[0])
    if not match:
        raise ValueError('malformed summary')
    suspended, restored = map(int, match.groups())
    return dict(suspended=suspended, restored=restored)


def exercise(binary, enabled, report, native_home=False):
    args = ['--memory-budget-mib', '1'] if enabled else []
    if native_home:
        args.append('--native-home')
    with fixture() as (base, hits), tempfile.TemporaryFile() as log:
        x = Display()
        browser = subprocess.Popen([binary, *args, base + 'live'], stderr=log)
        try:
            def wait(label, predicate):
                report['step'] = label
                return wait_for(label, predicate, browser)

            win = wait('window', lambda: next((w for w, t in x.windows().items()
                                               if 'Probe live ' in t), None))
            x.focus(x.d, win, 2, 0)

            def page(name, previous=None):
                def read():
                    match = re.search(rf'Probe {name} (\d+) (\d+)!', x.title(win))
                    if match:
                        return tuple(map(int, match.groups()))

                state = wait('document ' + name, read)
                if previous is not None:
                    # Require a new title update *after* activation, even if a
                    # cached title already shows progress since the first visit.
                    def advanced():
                        current = read()
                        return (current and current[0] == previous[0] and
                                current[1] > max(previous[1], state[1]))
                    wait('preserved form and JS ' + name, advanced)
                return state

            def sample(stage, tabs):
                report['step'] = stage
                report['samples'].append(dict(stage=stage, tabs=tabs, **measure(browser.pid)))

            def home():
                wait('Home', lambda: 'Home' in x.title(win))

            live = page('live')
            x.keys('Control_L', 't')
            home()
            x.address(base + 'submit')
            receipt = page('receipt')
            sample(STAGES[0], 2)

            # Leave a live site selected so every pristine Home is inactive.
            for _ in range(HOMES + 1):
                x.keys('Control_L', 't')
                home()
                time.sleep(0.5)  # consecutive Home titles are indistinguishable
            x.address(base + 'anchor')
            anchor = page('anchor')
            report['step'] = 'pressure hold'
            time.sleep(HOLD)
            page('anchor', anchor)
            sample(STAGES[1], HOMES + 3)

            # Each transition starts on a distinct live document. Using the
            # selected Home also prevents it being suspended a second time.
            report['activation_ns'] = []
            for name in DESTINATIONS:
                start = time.monotonic_ns()
                x.keys('Control_L', 'Page_Up')
                home()
                title = time.monotonic_ns()
                x.address(base + name)
                sent = time.monotonic_ns()
                page(name)
                report['activation_ns'].append(dict(
                    switch_to_title=title - start, address_entry=sent - title,
                    return_to_probe=time.monotonic_ns() - sent))
            x.keys('Control_L', 'Page_Up')
            page('receipt', receipt)
            x.keys('Control_L', 'Page_Up')
            page('live', live)
            sample(STAGES[2], HOMES + 3)
            report['step'] = 'Ctrl+Q'
            if browser.poll() is not None:
                raise RuntimeError('premature exit')
            x.keys('Control_L', 'q')
            if browser.wait(timeout=8) != 0:
                raise RuntimeError('unclean exit')
            report['clean_exit'] = True
            report['step'] = 'request counts'
            if hits != Counter(['live', 'submit', 'receipt', 'anchor', *DESTINATIONS]):
                raise RuntimeError('unexpected request counts')
            report['step'] = 'residency'
            counts = report['residency'] = residency(log, enabled)
            if native_home:
                if counts != dict(restored=0, suspended=0):
                    raise RuntimeError('native Home unexpectedly reclaimed')
            elif enabled:
                if not 0 < counts['restored'] == counts['suspended'] <= HOMES:
                    raise RuntimeError('expected paired Home transitions')
            elif counts and any(counts.values()):
                raise RuntimeError('unexpected default transitions')
            report['step'] = 'complete'
            report['gui_passed'] = True
        finally:
            report['posts'] = hits['receipt'] + hits['unexpected POST']
            if browser.poll() is None:
                browser.kill()
                browser.wait()
            x.close(x.d)


def worker(binary, enabled, native_home=False):
    report = dict(gui_passed=False, clean_exit=False, samples=[], step='startup')
    try:
        exercise(binary, enabled, report, native_home)
    except Exception as exc:
        report['error'] = type(exc).__name__
    samples = report['samples']
    report['memory_complete'] = (len(samples) == len(STAGES) and all(s['complete'] for s in samples))
    Path('result.json').write_text(json.dumps(report))


@contextmanager
def private_home():
    directory = tempfile.TemporaryDirectory(prefix='ozma-pressure-', dir='/tmp')
    try:
        yield directory.name
    finally:
        # D-Bus services can finish writing caches during profile removal.
        # Retry only directory cleanup, never a failed measurement.
        for attempt in range(5):
            try:
                directory.cleanup()
                break
            except OSError as exc:
                if exc.errno != errno.ENOTEMPTY or attempt == 4:
                    raise
                time.sleep(0.1)


def run(binary, mode):
    if mode not in ('default', 'budget', 'native'):
        raise ValueError('unknown pressure mode')
    with private_home() as home:
        env = dict(PATH='/usr/bin:/bin', HOME=home, LANG='C.UTF-8', GDK_BACKEND='x11',
                   GSETTINGS_BACKEND='memory', GIO_USE_VFS='local', NO_AT_BRIDGE='1',
                   GTK_IM_MODULE='gtk-im-context-simple', LIBGL_ALWAYS_SOFTWARE='1')
        for key in ('XDG_RUNTIME_DIR', 'XDG_DATA_HOME', 'XDG_CONFIG_HOME',
                    'XDG_STATE_HOME', 'XDG_CACHE_HOME', 'TMPDIR'):
            env[key] = os.path.join(home, key)
            os.mkdir(env[key], 0o700)
        command = ['xvfb-run', '-a', 'dbus-run-session', '--', sys.executable, '-IB', '-c',
                   'import sys; sys.path.insert(0, sys.argv[1]); import pressure; '
                   'pressure.worker(sys.argv[2], sys.argv[3] != "default", sys.argv[3] == "native")',
                   str(Path(__file__).resolve().parent), binary, mode]
        runner = subprocess.Popen(command, cwd=home, env=env, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  start_new_session=True)
        try:
            status = runner.wait(timeout=100)
        finally:
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(runner.pid, sig)
                except ProcessLookupError:
                    break
                time.sleep(0.2)
            runner.wait()
        if status:
            raise RuntimeError('private session failed')
        return json.loads((Path(home) / 'result.json').read_text())


def compare(binary, reverse=False):
    order = ('budget', 'default') if reverse else ('default', 'budget')
    result = dict(inactive_homes=HOMES, hold_seconds=HOLD, budget_mib=1,
                  order=order,
                  scope='Browser and descendants; smaps_rollup totals in KiB.')
    for mode in order:
        try:
            result[mode] = run(binary, mode)
        except Exception as exc:
            result[mode] = dict(gui_passed=False, memory_complete=False, samples=[],
                                step='private session', error=type(exc).__name__)
    baseline, budget = result['default'], result['budget']
    result['budget_minus_default_pss_kib'] = {
        a['stage']: b['pss_kib'] - a['pss_kib']
        for a, b in zip(baseline['samples'], budget['samples'])
        if a['complete'] and b['complete'] and a['stage'] == b['stage'] and a['tabs'] == b['tabs']
    }
    result['passed'] = (all(r['gui_passed'] and r['memory_complete'] for r in (baseline, budget))
                        and len(result['budget_minus_default_pss_kib']) == len(STAGES))
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--reverse', action='store_true', help='run the budget arm first')
    args = parser.parse_args()
    if not args.binary.is_absolute() or not args.binary.is_file() or not os.access(args.binary, os.X_OK):
        parser.error('expected an absolute path to an executable')
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.signal(signal.SIGTERM, terminate)
    text = json.dumps(result := compare(args.binary, args.reverse), indent=2) + '\n'
    if args.output:
        args.output.write_text(text)
    print(text, end='')
    sys.exit(0 if result['passed'] else 1)
